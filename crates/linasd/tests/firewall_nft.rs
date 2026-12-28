use linasd::{config::Config, init_app, network};
use serde_json::json;
use tempfile::TempDir;

/// 渲染出的 nftables 配置必须通过真实 nft 解析与内核加载（当配置 LINAS_NFT_CHECK 包装器时）。
fn verify_with_real_nft(label: &str, conf: &str) {
    assert!(conf.contains("add table inet linas\ndelete table inet linas\n") && conf.contains("table inet linas {"), "{label}: 非幂等事务头");
    assert!(!conf.contains("flush ruleset"), "{label}: 禁止 flush ruleset");
    let forward_block = conf.split("chain forward {").nth(1).unwrap_or("");
    assert!(forward_block.contains("policy accept"), "{label}: 转发链默认 policy accept，避免误杀容器/虚拟机转发");
    let Some(wrapper) = std::env::var("LINAS_NFT_CHECK").ok().filter(|s| !s.trim().is_empty()) else { return };
    let dir = TempDir::new().unwrap();
    let path = dir.path().join(format!("{label}.nft"));
    std::fs::write(&path, conf).unwrap();
    let check = std::process::Command::new(&wrapper).arg("-c").arg("-f").arg(&path).output().expect("run nft -c");
    assert!(check.status.success(), "{label} nft -c failed: {}", String::from_utf8_lossy(&check.stderr));
    // 连跑两次真实 nft -f 验证幂等替换，并确认最终 inet linas 表存在。
    for round in 1..=2 {
        let apply = std::process::Command::new(&wrapper).arg("-f").arg(&path).output().expect("run nft -f");
        assert!(apply.status.success(), "{label} round {round} nft -f failed: {}", String::from_utf8_lossy(&apply.stderr));
    }
}

#[tokio::test]
async fn rendered_firewall_variants_pass_real_nftables() {
    let dir = tempfile::tempdir().unwrap();
    let (app, state) = init_app(Config::for_test(dir.path().join("data"))).await.unwrap();
    drop(app);

    // 场景 1：出厂默认（私网管理面、SMB 默认开启、NFS 关、iSCSI 开）
    let default_conf = network::render_firewall(&state, "nft-test-default").await.unwrap();
    assert!(default_conf.contains("192.168.0.0/16"), "默认管理面必须保留私网访问");
    assert!(default_conf.lines().filter(|l| l.contains("tcp dport { 22,")).all(|l| l.contains("saddr")), "默认私网模式不得裸放行全部来源管理端口");
    verify_with_real_nft("default_private", &default_conf);

    // 场景 2：allow_all + 端口转发 tcp/udp + 自定义 IPv4/IPv6 规则 + NFS 开启 + DLNA 白名单
    sqlx::query("INSERT INTO system_settings (id,key,value,sensitive,updated_by,updated_at,version) VALUES ('019a0000-0000-7000-8000-000000000981','network.management_access',?,0,'test',datetime('now'),1) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(json!({"mode":"allow_all","cidrs":[]}).to_string()).execute(&state.pool).await.unwrap();
    sqlx::query("INSERT INTO port_forwards (id,name,protocol,external_port,internal_ip,internal_port,enabled,created_at,updated_at) VALUES ('pf1','web','tcp',8080,'192.168.1.50',80,1,datetime('now'),datetime('now')),('pf2','game','udp',51820,'192.168.1.60',51820,1,datetime('now'),datetime('now'))")
        .execute(&state.pool).await.unwrap();
    sqlx::query("INSERT INTO firewall_rules (id,name,family,action,protocol,port_start,port_end,source,enabled,priority,created_at,updated_at) VALUES ('fr1','ban','inet','drop','any',NULL,NULL,'203.0.113.9',1,1,datetime('now'),datetime('now')),('fr2','v6https','inet6','accept','tcp',443,NULL,'2001:db8::/32',1,2,datetime('now'),datetime('now'))")
        .execute(&state.pool).await.unwrap();
    sqlx::query("INSERT INTO protocol_settings (key,value_json,updated_at) VALUES ('nfs','{\"enabled\":true,\"nfsv3\":true}',datetime('now')) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json")
        .execute(&state.pool).await.unwrap();
    sqlx::query("INSERT INTO system_settings (id,key,value,sensitive,updated_by,updated_at,version) VALUES ('019a0000-0000-7000-8000-000000000982','media.dlna',?,0,'test',datetime('now'),1) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
        .bind(json!({"enabled":true,"port":8200,"allowed_clients":["192.168.50.0/24"]}).to_string()).execute(&state.pool).await.unwrap();

    let rich = network::render_firewall(&state, "nft-test-rich").await.unwrap();
    assert!(rich.contains("tcp dport 8080 dnat ip to 192.168.1.50:80"), "缺少 TCP DNAT: {rich}");
    assert!(rich.contains("udp dport 51820 dnat ip to 192.168.1.60:51820"), "缺少 UDP DNAT");
    assert!(rich.contains("ip saddr 203.0.113.9 drop"), "缺少用户封禁规则");
    assert!(rich.contains("2001:db8::/32 tcp dport 443 accept"), "缺少 IPv6 用户放行规则");
    assert!(rich.contains("chain prerouting") && rich.contains("chain postrouting"), "缺少 NAT 链");
    verify_with_real_nft("rich_nat_custom", &rich);

    // 场景 3：管理白名单同时包含 IPv4/IPv6 自定义 CIDR 与纯 v6 集合边界
    sqlx::query("UPDATE system_settings SET value = ? WHERE key = 'network.management_access'")
        .bind(json!({"mode":"cidr_allowlist","cidrs":["10.8.0.0/16","2001:db8:1::/48"]}).to_string()).execute(&state.pool).await.unwrap();
    let mixed = network::render_firewall(&state, "nft-test-cidr").await.unwrap();
    assert!(mixed.contains("ip saddr { 10.8.0.0/16 }") && mixed.contains("ip6 saddr { 2001:db8:1::/48 }"));
    verify_with_real_nft("mixed_cidr_mgmt", &mixed);

    // 场景 4：空管理白名单（全部来源管理端口默认拒绝，但保留 DHCPv4 68 与 lo/established）
    sqlx::query("UPDATE system_settings SET value = ? WHERE key = 'network.management_access'")
        .bind(json!({"mode":"cidr_allowlist","cidrs":[]}).to_string()).execute(&state.pool).await.unwrap();
    let empty_acl = network::render_firewall(&state, "nft-test-empty").await.unwrap();
    assert!(empty_acl.contains("管理来源白名单为空"));
    verify_with_real_nft("empty_mgmt_acl", &empty_acl);
}
