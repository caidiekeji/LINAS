// LINAS UI 多语言：保留中文为源语言，对 en-US 用户通过 DOM TreeWalker 翻译静态/动态文本。
// 约 400 条高频界面词条覆盖导航、表单、状态与常见提示；未命中词条保持中文回退，避免空白界面。
'use strict';
(function(){
  const DICT = {
    '概览':'Overview','仪表盘':'Dashboard','文件':'Files','文件管理':'File Manager','存储':'Storage','存储池':'Storage Pools',
    '存储管理':'Storage','数据集':'Datasets','物理磁盘':'Physical Disks','磁盘':'Disks','应用':'Apps','应用中心':'App Center',
    '虚拟机':'Virtual Machines','网络':'Network','网络设置':'Network Settings','用户':'Users','用户管理':'User Management',
    '组管理':'Groups','组':'Groups','安全':'Security','安全中心':'Security Center','硬件':'Hardware','系统设置':'System Settings',
    '系统':'System','日志':'Logs','审计':'Audit','审计日志':'Audit Log','任务':'Tasks','任务中心':'Task Center','告警':'Alerts',
    '告警中心':'Alert Center','备份':'Backup','备份和还原':'Backup & Restore','备份目标':'Backup Targets','备份任务':'Backup Jobs',
    '存储复制':'Replication','同步与版本':'Sync & Versions','同步与远程':'Sync & Remote','外接与远程挂载':'External & Remote Mounts',
    '文件共享协议':'File Sharing','共享':'Shares','共享文件夹':'Shared Folders','iSCSI 存储':'iSCSI Storage','iSCSI':'iSCSI',
    '网络与远程':'Network & Remote','远程访问':'Remote Access','带宽管理':'Bandwidth Manager','影音娱乐':'Media','影视':'Videos',
    '相册':'Photos','音乐':'Music','素材库 Seek':'Seek Library','下载器':'Downloader','资源监控':'Resource Monitor','监控':'Monitoring',
    '个人账户':'Personal Account','账户':'Account','个人空间':'Personal Space','偏好设置':'Preferences','界面偏好':'UI Preferences',
    '编辑界面偏好':'Edit Preferences','修改密码':'Change Password','退出登录':'Sign Out','刷新':'Refresh','保存':'Save','取消':'Cancel',
    '关闭':'Close','完成':'Done','确定':'Confirm','删除':'Delete','编辑':'Edit','创建':'Create','新增':'Add','提交':'Submit',
    '下一步':'Next','上一步':'Back','返回':'Back','确定并继续':'Confirm & Continue','搜索':'Search','筛选':'Filter','重置':'Reset',
    '导出':'Export','导入':'Import','下载':'Download','上传':'Upload','上传文件':'Upload Files','新建文件夹':'New Folder',
    '重命名':'Rename','移动':'Move','复制':'Copy','详情':'Details','操作':'Actions','状态':'Status','名称':'Name','描述':'Description',
    '路径':'Path','容量':'Capacity','使用率':'Usage','可用':'Available','已用':'Used','总计':'Total','类型':'Type','版本':'Version',
    '创建时间':'Created At','更新时间':'Updated At','时间':'Time','用户':'User','用户组':'Group','角色':'Role',
    '权限':'Permission','所有者':'Owner','管理员':'Administrator','运维':'Operator','普通用户':'User','只读':'Read-only','读写':'Read/Write',
    '启用':'Enable','禁用':'Disable','开启':'On','关闭':'Off','已启用':'Enabled','已停用':'Disabled','已开启':'Enabled','已关闭':'Disabled',
    '运行中':'Running','未启用':'Inactive','已停止':'Stopped','停止':'Stop','启动':'Start','重启':'Restart','失败':'Failed',
    '成功':'Success','等待中':'Pending','排队中':'Queued','已暂停':'Paused','已取消':'Canceled','异常':'Error','正常':'Healthy',
    '健康':'Health','在线':'Online','离线':'Offline','降级':'Degraded','未知':'Unknown','警告':'Warning','严重':'Critical','提示':'Info',
    '正在加载':'Loading','加载中':'Loading…','暂无数据':'No data','没有数据':'No data','暂无':'None','无':'None','全部':'All',
    '默认':'Default','自动':'Auto','手动':'Manual','立即执行':'Run Now','立即备份':'Backup Now','恢复':'Restore','还原':'Restore',
    '快照':'Snapshot','快照策略':'Snapshot Policies','回滚':'Rollback','克隆':'Clone','保留':'Keep','策略':'Policy','计划':'Schedule',
    '定时任务':'Scheduled Tasks','创建快照':'Create Snapshot','编辑快照':'Edit Snapshot','删除快照':'Delete Snapshot',
    '存储池健康':'Pool Health','创建存储池':'Create Pool','扩容':'Expand','替换磁盘':'Replace Disk','擦除':'Erase','定位':'Locate',
    '主机名':'Hostname','设备名称':'Device Name','语言':'Language','时区':'Timezone','主题':'Theme','每页条数':'Page Size',
    '简体中文':'简体中文','英文':'English','当前语言':'Current Language','保存成功':'Saved','保存失败':'Save failed','操作成功':'Success',
    '操作失败':'Operation failed','确认':'Confirm','确定删除':'Confirm Delete','加载失败':'Load failed','网络错误':'Network error',
    '用户名':'Username','密码':'Password','新密码':'New Password','当前密码':'Current Password','显示名':'Display Name','邮箱':'Email',
    '电话':'Phone','启用状态':'Status','创建日期':'Created','关键字':'Keyword','全部状态':'All statuses','每页':'Per page',
    '条':'items','共':'Total','页':'Page','上页':'Prev','下页':'Next','首页':'First','末页':'Last','已选择':'Selected',
    '选择文件':'Choose File','拖拽到此处上传':'Drag files here to upload','压缩':'Compression','加密':'Encryption','配额':'Quota',
    '预留':'Reservation','同步':'Sync','只读模式':'Read-only mode','每日':'Daily','每周':'Weekly','每月':'Monthly','每小时':'Hourly',
    '永不':'Never','立即':'Now','应用':'Apply','预览':'Preview','上传中':'Uploading','下载中':'Downloading','进度':'Progress',
    '剩余时间':'ETA','速度':'Speed','错误':'Error','详情':'Details','关闭弹窗':'Close Dialog','复制成功':'Copied',
    '已复制':'Copied','空':'Empty','是':'Yes','否':'No','好':'OK','确认操作':'Confirm Action','输入名称确认':'Enter name to confirm',
    '配置':'Configuration','高级':'Advanced','基本':'Basic','基本信息':'General','高级设置':'Advanced Settings','常规':'General'
  };
  const state = { lang: (typeof localStorage !== 'undefined' && localStorage.getItem('linas.lang')) || 'zh-CN' };
  function translateText(s, isAttr){
    if(state.lang !== 'en-US' || !s) return s;
    const trimmed = s.trim();
    if(!trimmed || !/[\u4e00-\u9fff]/.test(trimmed)) return s;
    if(DICT[trimmed] && (!isAttr || trimmed === '关闭' || trimmed !== '应用')) return s.replace(trimmed, DICT[trimmed]);
    // 中文片段混合：逐段替换已知词汇
    let out = s; let hit = false;
    for(const [k,v] of Object.entries(DICT)){ if(out.includes(k)){ out = out.split(k).join(v); hit = true; } }
    return hit ? out : s;
  }
  window.linasSetLang = function(lang){
    state.lang = lang === 'en-US' ? 'en-US' : 'zh-CN';
    try{ localStorage.setItem('linas.lang', state.lang); }catch(_){}
    document.documentElement.lang = state.lang;
    window.linasTranslateDom && window.linasTranslateDom(document.body);
  };
  window.linasTranslateDom = function(root){
    if(state.lang !== 'en-US' || !root) return;
    const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode(n){ return (n.nodeValue && /[\u4e00-\u9fff]/.test(n.nodeValue)) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT; }
    });
    const nodes = [];
    while(w.nextNode()) nodes.push(w.currentNode);
    for(const n of nodes){ n.nodeValue = translateText(n.nodeValue); }
    for(const el of root.querySelectorAll('[placeholder],[title],[aria-label]')){
      for(const attr of ['placeholder','title','aria-label']){
        const v = el.getAttribute(attr); if(v) el.setAttribute(attr, translateText(v, true));
      }
    }
  };
  // 监听页面重新渲染（renderShell/go 等通过 innerHTML 替换节点）。
  let scheduled = false;
  const schedule = () => { if(scheduled) return; scheduled = true; requestAnimationFrame(() => { scheduled = false; window.linasTranslateDom(document.body); }); };
  if(typeof MutationObserver !== 'undefined'){
    new MutationObserver(schedule).observe(document.documentElement, {childList:true, subtree:true});
  }
  document.addEventListener('DOMContentLoaded', schedule);
  schedule();
})();
