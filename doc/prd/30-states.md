> 加载时机：实现或测试任何带状态字段的对象、判断某个动作在给定状态下是否合法时加载 ｜ 依赖：01-conventions、02-derivation ｜ 本文件编号范围：S-01..S-16 与补充状态机 S-17..S-24

# 30 状态机

## 通用规则

- 所有状态迁移都在单个数据库事务内完成；并发迁移用 `version` 乐观锁，冲突返回 E-08。
- 未在迁移表中列出的（当前状态，事件）组合一律非法，返回 E-10，不修改字段，不产生部分副作用。
- 每个对象有一个持久状态字段；派生显示状态（如“需要处理”“正在重建”）不能写回主状态字段。
- 终态不再接受迁移；创建新对象代替复活。补充 S-17 中 Pool 的 `destroying`、S-18 的 `deleted` 与 S-19 的 `disabled` 属于可配置关闭，不视为对象删除。
- 副作用按顺序执行；需要外部命令的迁移由 S-06 Job 承载，Job 自身状态独立，业务对象停留在“进行中”状态直到 Job 成功。
- 时间触发（到期、自动归档）由持久化调度器驱动，系统重启后重新计算；不使用只在内存中的定时器。

## S-01 User 用户

对象 D-01；字段 `state`；初始 `active`；终态 `deleted`（删除后记录从主表移除，审计保留）。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| create | — | 创建校验通过 | active | 分配 UID，创建主目录 Dataset，发临时口令 |
| disable | active | 操作者有权；非 Owner；非最后管理员 | disabled | 撤销全部会话与 Token；不删除文件与 ACL |
| enable | disabled | 操作者有权；UID 未冲突 | active | 无；用户重新登录 |
| start_delete | active、disabled | 操作者有权；非 Owner；已选主目录处置；引用已转移 | deleting | 创建删除 Job；撤销会话；移除组成员；移除直接 ACL |
| finish_delete | deleting | 删除 Job 成功 | deleted | 移入保留文件夹或删除主目录；移除 D-01 |
| delete_failed | deleting | Job 失败 | deleting | 写 `last_error` 化字段到 Job.error，产生告警；界面显示重试删除 |
| reset_password | active、disabled | 操作者有权；本地账户 | 状态不变 | 写新口令哈希；临时口令 24 小时；撤销会话与 Token |
| unlock | active | 账户已锁定 | 状态不变 | 清空失败计数与 `locked_until` |

## S-02 Session 会话

对象 D-04；字段 `state`；初始 `pending`；终态 `expired`、`revoked`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| credential_ok | — | 用户 active；口令或目录认证成功 | pending 或 active | 需要 MFA 时为 pending，发 MFA 挑战；否则直接 active 并更新 last_login |
| mfa_pass | pending | 挑战未过期；TOTP 或通行密钥通过 | active | 更新 last_login；记录会话建立 |
| mfa_fail | pending | 失败次数 <5；未过期 | pending | MFA 失败计数 +1；达 5 次或过期转为 expired |
| mfa_timeout | pending | 挑战过期 | expired | 关闭连接 |
| idle_timeout | active | now − last_seen_at > 策略空闲时长 | expired | 下一次请求返回 401 |
| absolute_timeout | active | now > expires_at | expired | 无 |
| logout | pending、active | 用户主动退出 | revoked | 删除服务端会话缓存 |
| admin_revoke | pending、active | Admin 撤销；用户停用/删除；改密 | revoked | 终端/PWA/桌面本地会话立即锁屏；SSH 会话另行处理 |
| remember_device | active | 记住设备且未超最大期限 | active | 延长 expires_at 至策略记住时长，并写设备令牌 |

## S-03 Disk 磁盘

对象 D-06；字段 `state`；初始 `detected`；终态 `retired`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| discover | — | udev 发现块设备，满足最小容量 | detected | 登记序列号、型号、SMART 可读性 |
| classify | detected | 无 MBR/GPT 文件系统或为空白盘 | unassigned | 进入可用列表 |
| classify_foreign | detected | 检测到 ZFS 成员或外部文件系统 | unassigned | 标记 `has_unknown_data=true` 视图属性；界面提示数据将被覆盖 |
| assign | unassigned | 已加入某个创建/扩容事务 | assigned | 绑定 pool_id 与 vdev_id；清空未分配提示 |
| lost | assigned | 连续 30 秒未检测到设备或序列号不匹配 | missing | 池状态重算；若池降级产生告警 |
| rediscover | missing | 相同序列号重新出现，设备路径可重绑定 | assigned | 清除 missing 告警条件 |
| start_retire | unassigned、missing | Admin 确认；未属于任何池（missing 时已确认移除） | erasing | 创建擦除 Job |
| finish_erase | erasing | 擦除 Job 成功 | retired | 写退役记录；设备变为不可分配，直到重新登记 |
| erase_failed | erasing | Job 失败 | unassigned 或 missing | 记录失败原因；允许重试 |
| readopt | retired | Owner 输入 `READOPT`；设备重新插入且序列号一致 | unassigned | 清除 retired 标记；写 critical 审计 |
| export_release | assigned | 池已导出且移除该盘成员关系 | unassigned | 清除 pool_id；保留 SMART 历史 |

## S-04 Dataset 共享文件夹

对象 D-08；字段 `state`；初始 `active`；终态 `deleted`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| create_done | — | Pool online；ZFS Dataset 创建成功 | active | 挂载；初始化回收站目录与 ACL |
| lock | active | 加密 Dataset 密钥被卸载，或管理员手动锁定 | locked | 卸载挂载点；拒绝文件访问与共享；运行中任务标 interrupted |
| unlock | locked | 提供正确密钥；父 Pool online | active | 挂载；索引与任务可按需恢复 |
| start_delete | active、locked | Admin 且有 manage；确认删除意图；无保护快照约束 | deleting | 撤销共享；取消该 Dataset 相关任务；重命名为隐藏删除名 |
| finish_delete | deleting | ZFS destroy 成功 | deleted | 删除数据库记录；写审计；删除后不可恢复 |
| delete_failed | deleting | ZFS destroy 失败 | deleting | 记录错误；提供重试与诊断包入口 |
| export | active、locked | Pool 导出 | active 或 locked | 挂载点不可用；状态不变，界面依据 Pool 状态显示“不可用” |

## S-05 Snapshot 快照

对象 D-09；字段 `state`；初始 `creating`；终态 `deleted`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| create_ok | creating | ZFS snapshot 命令成功 | available | 计算 logical/referenced 大小；若为自动快照写入方案 last_run |
| create_fail | creating | ZFS 命令失败 | deleting | 写入任务错误；尝试清理半成品；失败保留告警 |
| hold | available | 操作者提供 hold_reason | available | hold=true；阻止保留策略删除 |
| release_hold | available | 无外部 hold 引用 | available | hold=false |
| start_delete | available | 非保护快照或 hold 已释放；未被恢复/复制任务使用 | deleting | 从可见列表隐藏；保留记录直到成功 |
| finish_delete | deleting | ZFS destroy 成功 | deleted | 删除记录；写审计 |
| delete_fail | deleting | ZFS 命令失败 | available | 恢复记录；错误写审计；告警 |

## S-06 Job 任务

对象 D-20；字段 `state`；初始 `queued`；终态 `succeeded`、`failed`、`canceled`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| dequeue | queued | 资源许可；并发未满；无同一资源互斥任务 | running | 写 started_at；attempt=1；发进度事件 |
| pause | running | can_pause=true；任务实现支持挂起 | paused | 保存断点；释放 CPU 但不释放资源锁 |
| resume | paused | 断点有效；资源仍可用 | running | 恢复执行 |
| pause_timeout | paused | 暂停超过 24 小时 | canceled | 释放资源锁；清理临时文件；写审计 |
| progress | running | 0≤progress≤100 | running | 节流写库（≥1 秒）并推送 WebSocket |
| complete | running | 业务成功 | succeeded | progress=100；写 ended_at；触发完成事件 |
| fail | running | 业务失败或异常 | failed | 写 ended_at 与 error；按规则通知与告警 |
| cancel_queued | queued | 操作者有权限 | canceled | 从队列移除；不执行 |
| cancel_running | running | can_cancel=true | canceled | 发送终止；等待 ≤30 秒；超时强杀进程组；清理临时资源 |
| interrupt | running、paused | 系统重启、断电、服务异常终止 | interrupted | 下次启动扫描并决定是否可重试 |
| retry | interrupted、failed | resumable=true；未超过重试策略；操作者或调度器触发 | queued | attempt+1；保留原 payload；记录上次错误 |
| retry_exhausted | failed | attempt ≥ 策略上限 | failed | 不再自动重试 |

## S-07 ShareLink 外部分享链接

对象 D-25；字段 `state`；初始 `active`；终态 `expired`、`exhausted`、`revoked`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| create | — | 资源存在；创建者有分享权限；口令与过期校验 | active | 生成 22 位 slug；若设置过期则调度到期任务 |
| access | active | 口令正确（若有）；未过期；未超限额 | active | 下载链接：download_count+1，达到 max_downloads 时转 exhausted；上传/文件请求同理由文件请求对象计数 |
| expiry | active | now ≥ expires_at | expired | 拒绝访问；写审计 |
| limit | active | download_count ≥ max_downloads | exhausted | 拒绝访问；写审计 |
| revoke | active | 创建者或 Admin | revoked | 写 revoked_at；立即失效；写审计 |
| extend | active | 创建者或 Admin 修改过期时间到未来 | active | 更新 expires_at；重排到期任务 |

## S-08 BackupJob 备份任务配置

对象 D-18；字段 `enabled` 派生状态 `enabled`、`paused`、`deleting`；初始 `enabled`；终态 `removed`（记录移除）。单次运行状态属于 S-06，不写回配置状态。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| pause | enabled | Admin；无会破坏一致性的结构编辑 | paused | 取消下一次调度；当前运行实例不中断 |
| resume | paused | 目标状态可非 ready；源允许暂不可用 | enabled | 重算 next_run_at |
| start_delete | enabled、paused | Admin；无运行中实例或已取消 | deleting | 阻止新调度与编辑 |
| finish_delete | deleting | 元数据清理完成 | removed | 删除 D-18 与调度；恢复点保留可被 A-74 直接选择 |
| schedule_tick | enabled | cron 到期；无同任务运行中 | enabled | 创建 BackupRun Job；更新 last_run_at |
| run_success | enabled、paused 或运行中不受配置状态影响 | BackupRun succeeded | 配置状态不变 | 写 last_success_at、last_run_state=success；触发保留清理；写覆盖度缓存 |
| run_failure | 同上 | BackupRun failed 或 canceled | 配置状态不变 | last_run_state=failed；连续失败计数 +1；按阈值告警 |

## S-09 AppInstallation 应用实例

对象 D-30；字段 `state`；初始 `installing`；终态 `removed`（记录移除，卸载 Job 保留 7 天）。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| install_ok | installing | 镜像拉取、容器创建、卷初始化、健康检查通过 | running | 若 auto_start=false 可直接进入 stopped；写审计 |
| install_fail | installing | 任一步骤失败 | failed | 清理已创建容器；保留卷与日志；写 last_error |
| start_begin | stopped、failed、needs_attention、running 重启 | 依赖服务可用；端口未被占；资源限额可分配 | starting | 启动容器（依赖顺序）；记录操作者 |
| start_ok | starting | 健康检查通过或未定义健康检查时容器 running 持续 10 秒 | running | health=healthy（未定义时为 unknown）；清空 last_error |
| start_fail | starting | 容器退出、健康检查超时 120 秒、端口绑定失败 | failed | 写 last_error；不自动无限重启（重启循环上限 3 次后标 failed） |
| need_attention | running | 容器缺失、异常退出且重启策略耗尽、外部依赖卷丢失 | needs_attention | 写 last_error；通知 Admin；保留权限与卷 |
| stop_begin | running、failed、needs_attention、starting | 操作者有权；非 updating | stopping | 发送 SIGTERM；等待 30 秒 |
| stop_ok | stopping | 容器停止或已不存在 | stopped | 写审计 |
| stop_fail | stopping | 30 秒内未退出 | failed | 标 last_error；操作者可“强制停止”重试 |
| update_begin | running、stopped、failed | 新版本签名与兼容预检通过；无同应用任务 | updating | 如支持则创建 pre_upgrade 快照；拉取新镜像；记录 previous_version |
| update_ok | updating | 新容器健康检查通过 | running 或 stopped（按原运行意图） | 写 version；清空 previous_version 保留提示；写审计 |
| update_fail_rollback | updating | 新版本失败且 rollback_supported=true | running 或 stopped | 恢复旧镜像与卷；写 failed 记录；告警 |
| update_fail | updating | 新版本失败且无回滚 | failed | 保留失败容器日志；写 last_error；告警 |
| remove_begin | running、stopped、failed、needs_attention | 操作者有权；先停止运行中实例 | removing | 移除入口域名；停止容器；按用户选择保留或删除卷 |
| remove_ok | removing | 容器与镜像引用清理完成 | removed | 删除 D-30；若保留卷则写审计审计项 `app.volumes_retained` |

## S-10 Container 容器

对象 D-31；字段 `state`；来自 Docker 事件对账，初始 `created`；终态 `removing`（Docker 删除成功后移除 D-31 记录）。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| create | — | Docker 创建成功 | created | 写入 docker_id、image digest、mounts |
| start | created、exited、paused | 镜像存在；端口可用；宿主资源许可 | running | 写 started_at；健康检查按镜像配置 |
| pause | running | Docker pause 成功 | paused | 不计入应用健康检查失败 |
| unpause | paused | Docker unpause 成功 | running | 无 |
| die | running、paused、restarting | 主进程退出 | exited | 写 exit_code；按 restart_policy 决定是否重试 |
| restart | running | 重启策略触发或用户重启 | restarting | 5 秒内重复启动超 3 次则不再自动重试并进入退避 |
| restart_ok | restarting | 启动成功 | running | 重启计数清空条件：运行持续 60 秒 |
| remove | created、exited、running、paused | 先停止或强制 kill | removing | 移除容器；保留命名卷除非显式删除 |
| remove_ok | removing | Docker 删除成功 | removing | 删除 D-31 记录；对账应用状态 |
| dead | running、exited、restarting | Docker 报告 dead 或挂载不可恢复 | dead | D-31.state=dead；owner_app 进入 needs_attention |

## S-11 Vm 虚拟机

对象 D-33；字段 `state`；初始 `defined`；终态 `stopped`（停止后仍可再次启动）。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| define | — | 配置校验；卷与 ISO 存在；资源上限内 | defined | 生成 libvirt XML；写 D-33 |
| start_begin | defined、stopped、error | 资源可分配；直通设备空闲；无同 VM 任务 | starting | 若 autostart=last_state 记录意图；分配 VNC 端口；锁定直通租约 |
| start_ok | starting | libvirt 报告 running；guest agent 可选 | running | 写 vnc_port；写审计 |
| start_fail | starting | 超时 120 秒或 libvirt error | error | 写 state_error；释放租约与 VNC 端口 |
| pause | running | Admin；libvirt suspend 成功 | paused | 写审计 |
| resume | paused | libvirt resume 成功；资源仍满足 | running | 无 |
| stop_begin | running、paused、starting、error | 用户/系统关机；无更新锁 | stopping | 发送 ACPI 或 destroy（强制）；等待 120 秒 |
| stop_ok | stopping | libvirt 报告 shut off | stopped | 释放 VNC 与直通设备；写审计 |
| stop_timeout | stopping | 120 秒未关机 | error | 提示可强制断电；不自动 destroy |
| reboot_begin | running | libvirt reboot 成功 | rebooting | 无 |
| reboot_ok | rebooting | 虚拟机重新进入 running | running | 清除 state_error |
| crash | running | libvirt 检测 guest 崩溃 | error | 写 state_error；按 autostart=last_state 仅在宿主机重启时生效，不自动循环启动 |
| acknowledge_error | error | Admin 确认 | stopped | 清除 state_error；允许重新启动 |
| undefine | stopped、error、defined | 无运行任务；确认卷保留或删除 | removed | 删除 D-33；按选择删除或保留磁盘卷；写审计 |

## S-12 Certificate 证书

对象 D-49；字段 `state`；初始 `pending`；终态 `revoked`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| created | — | 自签/上传成功；now < valid_to | valid | 若已过期转 expired；写审计 |
| acme_order | — | 订单创建 | pending | 发挑战；写 `last_error` 与 `next_retry`；30 分钟内未完成仍保持 pending 并记录超时，等待重试 |
| acme_ok | pending、expired、renewal_failed | 证书链验证通过且私钥匹配；now < valid_to | valid | 原子替换证书与私钥；重载绑定服务；写审计 |
| acme_fail | pending | 挑战失败或超时 | pending | 写 last_error 与下次重试；产生告警；ACME 证书由 next_retry 字段控制 |
| nearing_expiry | valid | valid_to − now ≤ 30 天 | expiring | 30 天通知一次；触发自动续签（若开启） |
| renew_fail | expiring、valid | 自动或手动续签失败 | renewal_failed | 保留旧证书与绑定；退避重试；按 30/7/1 天提醒 |
| expired | valid、expiring、renewal_failed | now ≥ valid_to | expired | 绑定服务使用旧证书继续 TLS 握手失败或由管理员替换；critical 告警；规则标 error 需处理 |
| renewed | expiring、renewal_failed | 新证书成功 | valid | 更新有效期与指纹；不改 SAN 外域名 |
| revoke | pending、valid、expiring、expired、renewal_failed | 未被系统默认或 active 规则引用或 Admin 先解除绑定 | revoked | 删除私钥；拒绝新握手 |
| delete | 任意非 revoked | 至多一次；无引用 | removed | 删除 D-49 与密钥；写审计 |

## S-13 SystemUpdate 系统更新操作

对象：更新操作记录（D-51 关联的运行时与持久化记录）；当前无独立 D 实体时的最小字段：`id`、`release_id`、`state`、`phase`、`progress`、`error`、`scheduled_at`、`started_at`、`ended_at`。初始 `checking`；终态 `completed`、`failed`、`rolled_back`、`canceled`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| check | — | 在线或离线模式判定；服务器签名 | checking | 写入清单缓存 |
| available | checking | 存在更高版本且 min_current_version 满足 | available | 展示可下载项；通知 |
| none | checking | 无新版本 | up_to_date | 记录 last_check；结束 |
| schedule | available、downloaded | Admin 选择时间 5 分钟–24 小时 | scheduled | 保存计划；条件不满足跳过并回 available/downloaded |
| download_start | available、downloaded | 目标空间足够；签名有效 | downloading | 写临时分片；进度事件 |
| download_ok | downloading | SHA-256 匹配清单 | downloaded | 标记 downloaded |
| download_fail | downloading | 网络错误或校验失败 | available（保留分片可续传）或 failed（校验失败删除分片） | 写错误；校验失败产生安全告警 |
| install_begin | downloaded、scheduled | 预检通过；Admin 口令确认；无并发更新/恢复；配置快照成功 | installing | 写入非活动槽；停止应用/VM；记录恢复列表 |
| cancel_write | installing | 尚未写启动项；写入阶段 | canceled | 清理目标槽与 staging；当前槽继续运行 |
| install_commit | installing | 槽写入校验成功；配置快照已写 | staged | 设置下一启动项为新槽；`boot_ok=0`；尝试次数=0 |
| reboot | staged | 切换启动项完成 | verifying | 系统重启；新槽启动，尝试次数+1 |
| verify_ok | verifying | linasd、数据库迁移、池导入、核心服务、网络健康 | completed | `boot_ok=1`；写更新历史与审计；覆盖旧槽；重启后展示完成页 |
| verify_fail_retry | verifying | 尝试次数 <3 且本地控制台判定可重试 | verifying | 重启并尝试次数+1 |
| auto_rollback | verifying、staged | 尝试次数达 3 或健康检查明确失败 | rolling_back | 启动器切回旧槽；写告警；保留现场日志 |
| rollback_ok | rolling_back | 旧槽启动健康；系统配置快照还原成功 | rolled_back | 通知 Admin；记录历史；写审计 |
| rollback_manual | completed | Admin 输入 `ROLLBACK`；存在上一可用槽；当前槽健康 | rolling_back | 快照当前配置；切换旧槽；重启 |
| install_fail_pre_commit | installing | 写槽失败或断电（未提交启动项） | failed | 当前槽继续运行；清理目标槽；写错误与诊断入口 |
| timeout_skip | scheduled | 条件不满足或超过计划 24 小时 | downloaded 或 available | 通知 Admin；不安装 |

## S-14 Alert 告警

对象 D-22；字段 `state`；初始 `active`；终态 `resolved`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| trigger | — | 规则持续条件满足；同规则同资源无 active/acknowledged 告警 | active | 创建告警；按级别通知；写系统日志 |
| repeat | active、acknowledged | 条件仍满足 | 状态不变 | occurrence_count+1；last_seen_at；遵守静音窗口与通知频控 |
| acknowledge | active | Operator+ | acknowledged | 记录确认人；停止重复通知 |
| resolve_auto | active、acknowledged | 规则指标恢复或资源删除（系统补记 reason） | resolved | resolved_at；保存自动解决标记 |
| resolve_manual | active、acknowledged | Admin 填写说明；条件仍满足时下次评估可重新触发 | resolved | resolved_at；记录处理说明；写审计 |
| mute | active、acknowledged | Operator+；15 分钟 | 状态不变 | 仅通知静音截止时间；仪表盘仍显示 |
| reopen | resolved | 不迁移旧对象：条件再次满足创建新告警 | — | 新告警 `recurrence_of` 指向旧 ID |
| rule_removed | active、acknowledged | 规则删除或停用；安全事件仅由 A-85 解决 | resolved | 记录原因；不再评估 |

## S-15 NetworkInterface 网络接口

对象 D-45；字段 `state`；初始 `down`（物理口）或 `unmanaged`；终态：接口删除后记录移除。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| link_up | down | 内核 `Operstate=up` 或 Wi-Fi 已关联；接口 method≠disabled | up | 启动 DHCP 或应用静态地址；mDNS 重新宣告 |
| link_down | up | 载波丢失或 Wi-Fi 断开 | down（Wi-Fi 自动重连期间为 connecting） | 地址保留但路由失效；默认路由重算；链路告警 |
| associate | down、error | Wi-Fi SSID 配置存在 | connecting | 启动 wpa_supplicant；60 秒超时 |
| associated | connecting | 4 次握手成功并获取地址（若 DHCP） | up | 写连接结果；清空 last_error |
| connect_fail | connecting | 超时或认证失败 | error | 写 last_error；指数退避重连（5/10/30/60 秒） |
| config_apply | 任意受管状态 | 配置事务提交 | 状态按链路实际重算 | 重载网络；失败回滚旧配置并标 error 于配置事务，不覆盖接口状态 |
| unmanage | up、down、error | Admin 将接口标记不受管 | unmanaged | 停止管理 DHCP/地址；不修改硬件 |
| manage | unmanaged | 配置合法；接口存在 | down 或 up | 纳入管理并应用配置 |
| delete | down、error、unmanaged | 逻辑接口无引用；非物理承载口 | removed | 删除 VLAN/Bond/Bridge 配置与设备 |

## S-16 DownloadTask 下载任务

对象 D-36；字段 `state`；初始 `queued`；终态 `completed`、`failed`、`canceled`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| enqueue | — | 协议启用；目标 Dataset active 可写；≤单任务大小上限；授权通过 | queued | 写任务记录；磁力解析阶段 `phase=resolving_metadata`，≤60 秒≤50 MiB |
| metadata_ok | queued | 磁力元数据解析成功；总大小 ≤上限 | queued | 写名称、total_bytes、文件列表 |
| metadata_fail | queued | 解析失败或超限 | failed | 写 error；释放临时元数据 |
| start | queued | 活动下载数 <最大活动；全局速度令牌允许 | downloading | 分配连接；进度开始 |
| pause | queued、downloading、seeding | 用户操作或服务停止 | paused | 保存断点；释放连接；保留文件 |
| resume | paused | 目标 Dataset 可写；活动数允许 | queued | 重新进入队列；断点续传 |
| downloading_done | downloading | 已校验全部数据 | seeding（BT 且做种策略未立即完成）或 completed（HTTP/磁力无做种/分享率或时间为 0） | 文件原子重命名到目标路径；清除临时后缀 |
| start_seed | downloading | BT 完成；协议允许做种 | seeding | 写 share_ratio=0；开始上传计数 |
| seed_stop | seeding | 分享率≥上限（非 0）或做种时间≥上限（非 0）或用户停止做种 | completed | 停止上传；保留文件 |
| pause_seed | seeding | 用户暂停 | paused | 停止上传；保留文件 |
| complete | downloading、seeding | 下载与做种目标完成 | completed | 记录完成时间；活动任务数减 1；触发队列下一个 |
| fail | queued、downloading、seeding | 网络不可恢复错误、磁盘写满、下载协议拒绝、目标 Dataset 锁定 | failed | 写 error；保留已下载文件；释放连接 |
| retry | failed、paused | 目标可写；错误可重试；磁盘空间足够；用户触发 | queued | 清除 error；保留断点；attempt+1 |
| cancel | queued、downloading、paused、seeding | 用户操作 | canceled | 停止传输；按用户选择保留部分文件（默认保留并改名 `.part`）或删除 |
| interrupt | downloading、seeding | 服务重启或崩溃 | queued 或 paused | 保存断点并标 `interrupted` 到 error 视图属性；服务启动后恢复为 queued |

## 补充状态机

### S-17 Pool 存储池

对象 D-07；字段 `state`；初始 `creating`；终态 `destroying` 后记录删除。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| create_ok | creating | ZFS 池创建成功；vdev 全部在线 | online | 写 GUID；导入并挂载 Dataset；同步 ACTIVE 热备 |
| create_fail | creating | 任一步失败 | faulted | 保留日志与磁盘状态为 unassigned；不自动销毁 |
| degrade | online | 任一 vdev 缺盘且仍有冗余 | degraded | health=degraded；告警；启动重建按钮可用 |
| fault | online、degraded、unavailable | 冗余耗尽或关键 vdev 离线 | faulted | 只读或不可用；critical 告警；禁止新写入任务 |
| offline | online、degraded | Admin 手动下线或硬件全部失联 | offline | 卸载 Dataset；停止共享；拒绝任务调度 |
| online_again | offline、degraded、unavailable | ZFS 导入成功且成员满足 | online 或 degraded | 重挂 Dataset；恢复共享；索引重建 |
| unavailable | degraded、offline | 导入失败或关键设备缺失 | unavailable | 保留配置；显示可导入/修复操作 |
| export_ok | online、degraded | 停止使用方；无运行中任务；无锁定加密 Dataset 阻止 | exported | 卸载并导出；Dataset 显示不可用；密钥封套保留 |
| import_ok | exported、unavailable、offline | 存在可导入池且无同名冲突 | online 或 degraded | 恢复 Dataset 映射；保留 ids；写审计 |
| start_destroy | online、degraded、faulted、offline、exported、unavailable | Admin/Owner 二次确认；若 faulted 需确认数据不可恢复；所有 Dataset 停止使用 | destroying | 禁止恢复；创建 destroy Job；可用空间逐步释放 |
| finish_destroy | destroying | 所有 Dataset 删除完成 | removed | 删除 D-07；磁盘状态回 unassigned；写 critical 审计；擦除按需另选 |

### S-18 QuarantineItem 隔离项

对象 D-53；字段 `state`；初始 `quarantined`；终态 `restored`、`deleted`。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| quarantine | — | 防病毒检测到威胁；隔离区可写；原子移动成功 | quarantined | 写 D-53；expires_at=now+30 天；告警 |
| restore | quarantined | Admin 口令；原路径可写或另存 | restored | 还原文件；扩展属性记录原路径；critical 审计 |
| delete | quarantined | Admin 确认 | deleted | 覆盖删除隔离文件；写审计 |
| expire | quarantined | now ≥ expires_at 或隔离区超限清理 | deleted | 删除文件；记录过期删除事件 |

### S-19 UpsDevice UPS

对象 D-52；字段 `state`；初始 `unknown`；无终态，移除后记录删除。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| detect | — | USB HID UPS 匹配成功并读取到状态 | online | 写型号与能力 |
| on_battery | online、charging | 输入电压丢失 | on_battery | 启动计时；通知 warning；若关机动作开启则计时关机 |
| low_battery | on_battery、charging | 电量低于驱动 low 阈值或剩余续航低于配置最小值 | low_battery | critical 告警；立即进入快速关机 |
| ac_return | on_battery、low_battery | 输入电压恢复 | charging | 取消关机（若最终断电前）；进入充电 |
| charge_done | charging | 电量 ≥95% | online | 无 |
| replace_battery | online、charging、on_battery | 驱动报告需要更换 | replace_battery | warning 告警；不触发关机逻辑（除非低电量） |
| comm_lost | 任意非 unknown | 60 秒未读到有效 HID 数据 | unknown | 告警；不触发关机；主 UPS 标记不可用 |
| disable | 任意 | Admin 禁用 | disabled | 停止关机动作；仍保留状态展示 |
| remove | 任意 | Admin 确认移除 | removed | 删除 D-52；写审计 |

### S-20 DirectoryBinding 目录绑定

对象 D-50；字段 `state`；初始 `disabled`；无终态，解绑后记录删除。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| enable | disabled | 测试连接通过；Owner 确认 admin 映射；仅一个绑定 | connected | 启动首次同步 Job；设置同步周期 |
| sync_ok | connected、degraded、error | 同步完成；无错误 | connected | 更新 last_sync_at；清理缓存差异 |
| sync_degraded | connected | 连接可用但部分查询超时/被截断 | degraded | 告警 warning；保留上次成功用户缓存 |
| connection_fail | connected、degraded | 连续 3 次连接失败 | error | 告警；目录用户登录 fail closed；本地 Owner 不受影响 |
| recover | error、degraded | 连接与同步恢复 | connected | 清除错误；重算映射 |
| disable | connected、degraded、error | Admin 停用 | disabled | 撤销目录用户会话；目录用户标 disabled；保留数据与映射配置 |
| unbind | disabled | 无同步任务 | removed | 清除凭据与映射；写审计 |

### S-21 BackupTarget 备份目标

对象 D-17；字段 `state`；初始 `untested`；无终态，删除后记录移除。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| test_ok | untested、error、ready | 写/读/删探测成功；仓库可访问 | ready | 更新 last_test_at、容量、last_error=null |
| test_fail | untested、ready、error | 探测失败 | error | 写 last_error；已有备份任务运行中不中断当前连接但标记目标错误 |
| probe_ok | ready | 日常容量刷新成功 | ready | 更新容量 |
| probe_fail | ready | 连续 3 次容量刷新失败 | error | 告警；下次任务运行前重试测试 |
| credential_rotate | ready | 无运行任务；重加密成功 | ready | 新密钥生效；旧密钥保留用于历史快照解密 |
| delete | untested、ready、error | 无任务引用；无运行中任务 | removed | 删除凭据；远端仓库数据不自动删除 |

### S-22 RemoteMount 远程挂载

对象 D-13；字段 `state`；初始 `unmounted`；无终态，删除后记录移除。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| mount | unmounted、error | 凭据有效；网络可达；挂载点空闲 | mounting | 发起挂载（超时 30 秒） |
| mount_ok | mounting | 内核/用户态挂载成功且目录可读 | mounted | 写 last_error=null；更新索引映射（只读挂载） |
| mount_fail | mounting、mounted | 凭据、网络、远端路径错误或连接丢失 | error | 写 last_error；告警；不自动无限重试（退避 1/5/15 分钟） |
| unmount | mounted | 无打开写入句柄；用户操作或系统关机 | unmounted | 卸载；释放挂载点；写审计 |
| auto_resume | unmounted | 开机且 auto_mount=true | mounting | 启动后并入挂载队列 |

### S-23 ReverseProxyRule 反向代理规则

对象 D-48；字段 `state`；初始 `pending`；无终态，删除后记录移除。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| create_valid | — | 主机名唯一；端口合法；证书匹配；上游策略通过；测试可达 | active | 写入配置并热重载监听路由；写审计 |
| create_unreachable | — | 上述校验通过但测试上游失败 | error | 写 last_error；不写入监听路由 |
| activate | pending、error | 重新测试通过；证书匹配 | active | 热重载路由；清空 last_error；写审计 |
| deactivate | active | 用户停用或应用托管关闭 | pending | 移除监听路由；关闭已有连接（≤30 秒） |
| broken | active | 证书不再匹配、上游删除或应用停用 | error | 移除监听路由；写 last_error；不影响其他规则 |
| fix_retest | error | 依赖恢复；测试通过 | active | 恢复路由；写审计 |

### S-24 VmSnapshot 虚拟机快照

对象 D-34；字段 `state`；初始 `creating`；终态 `deleted`（删除后记录移除）。

| 事件 | 从 | 守卫 | 到 | 副作用 |
| --- | --- | --- | --- | --- |
| create_ok | creating | 停止或 qemu-guest-agent 冻结后创建磁盘快照成功 | available | 写 size_bytes；parent_id 指向当时最新快照 |
| create_fail | creating | 快照创建失败 | failed | 写错误；清理不完整内部快照；不删除原 VM 磁盘 |
| revert_begin | available | VM 停止；快照链完整 | reverting | 保存回滚前自动快照（pre_restore）；恢复磁盘为指定快照状态 |
| revert_ok | reverting | 磁盘替换成功 | available | 丢弃该快照之后的链；更新 parent_id；写审计 |
| revert_fail | reverting | 磁盘恢复失败 | failed | VM 保持停止；告警；保留 pre_restore 快照用于恢复 |
| delete_begin | available、failed | 无子快照引用；VM 停止或支持在线删除 | deleting | 合并磁盘层 |
| delete_ok | deleting | 合并完成 | removed | 删除 D-34；释放空间；写审计 |
| delete_fail | deleting | 合并失败 | failed | 写错误；快照记录恢复为 available；告警 |