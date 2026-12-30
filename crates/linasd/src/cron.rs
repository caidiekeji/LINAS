//! 统一 5 段 cron 表达式解析与匹配（分钟、小时、日、月、星期，系统本地时区）。
//! 位掩码单次解析消除多份私有实现漂移，并修复旧 `valid_cron` 以 value=0/1 试配导致误判的问题。

use chrono::{DateTime, Datelike, Timelike, Utc};

const FIELD_RANGES: [(u32, u32); 5] = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CronSchedule {
    masks: [u64; 5],
    dom_star: bool,
    dow_star: bool,
}

fn parse_field(spec: &str, min: u32, max: u32, is_weekday: bool) -> Result<u64, String> {
    if spec.is_empty()
        || !spec
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '*' | '/' | ',' | '-'))
    {
        return Err(format!("cron 字段仅允许数字与 * / , - 字符: {spec}"));
    }
    let mut mask: u64 = 0;
    for item in spec.split(',') {
        if item.is_empty() {
            return Err(format!("cron 列表含空项: {spec}"));
        }
        let (base, step) = match item.split_once('/') {
            Some((a, b)) => {
                if b.contains('/') {
                    return Err(format!("cron 步长含多个 '/': {item}"));
                }
                let s: u32 = b.parse().map_err(|_| format!("cron 步长非法: {item}"))?;
                if s == 0 {
                    return Err(format!("cron 步长不能为 0: {item}"));
                }
                (a, s as usize)
            }
            None => (item, 1),
        };
        let (start, end) = if base == "*" {
            (min, max)
        } else if let Some((a, b)) = base.split_once('-') {
            let a: u32 = a.parse().map_err(|_| format!("cron 范围起点非法: {item}"))?;
            let b: u32 = b.parse().map_err(|_| format!("cron 范围终点非法: {item}"))?;
            if a > b {
                return Err(format!("cron 范围起点大于终点: {item}"));
            }
            (a, b)
        } else {
            let a: u32 = base.parse().map_err(|_| format!("cron 数值非法: {item}"))?;
            // 标准 cron 语义：`5/15` 表示从 5 到字段上限按步长执行
            let end = if item.contains('/') { max } else { a };
            (a, end)
        };
        if start < min || end > max {
            return Err(format!("cron 数值超出 {min}..={max} 范围: {item}"));
        }
        for v in (start..=end).step_by(step) {
            let bit_pos = if is_weekday { v % 7 } else { v };
            mask |= 1u64 << bit_pos;
        }
    }
    Ok(mask)
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err("cron 表达式必须为 5 个字段".into());
        }
        let mut masks = [0u64; 5];
        for (i, part) in parts.iter().enumerate() {
            let (min, max) = FIELD_RANGES[i];
            masks[i] = parse_field(part, min, max, i == 4)?;
        }
        Ok(Self {
            masks,
            dom_star: parts[2] == "*",
            dow_star: parts[4] == "*",
        })
    }

    fn date_matches(&self, day: u32, month: u32, weekday_sun0: u32) -> bool {
        if (self.masks[3] & (1u64 << month)) == 0 {
            return false;
        }
        let dom_hit = (self.masks[2] & (1u64 << day)) != 0;
        let dow_hit = (self.masks[4] & (1u64 << weekday_sun0)) != 0;
        // 标准 cron 语义：日与星期同时被显式限定时取并集，否则取被限定的那个维度。
        match (self.dom_star, self.dow_star) {
            (true, true) => true,
            (true, false) => dow_hit,
            (false, true) => dom_hit,
            (false, false) => dom_hit || dow_hit,
        }
    }

    pub fn matches_local(&self, minute: u32, hour: u32, day: u32, month: u32, weekday_sun0: u32) -> bool {
        (self.masks[0] & (1u64 << minute)) != 0
            && (self.masks[1] & (1u64 << hour)) != 0
            && self.date_matches(day, month, weekday_sun0)
    }

    pub fn matches_utc(&self, dt: DateTime<Utc>) -> bool {
        let local = dt.with_timezone(&chrono::Local);
        self.matches_local(
            local.minute(),
            local.hour(),
            local.day(),
            local.month(),
            local.weekday().num_days_from_sunday(),
        )
    }

    /// 从 `from` 之后的下一分钟起查找下一次触发时间（最长向前搜索 366 天）。
    /// 非匹配日期快进到下一个本地整点边界，避免逐分钟空转扫描全年。
    pub fn next_after(&self, from: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let mut ts = (from.timestamp() / 60 + 1) * 60;
        let limit = ts + 366 * 86_400;
        while ts <= limit {
            let cand = DateTime::from_timestamp(ts, 0)?;
            let local = cand.with_timezone(&chrono::Local);
            if self.date_matches(
                local.day(),
                local.month(),
                local.weekday().num_days_from_sunday(),
            ) {
                if (self.masks[1] & (1u64 << local.hour())) != 0
                    && (self.masks[0] & (1u64 << local.minute())) != 0
                {
                    return Some(cand);
                }
                ts += 60;
            } else {
                let mins_to_next_hour = 60 - i64::from(local.minute());
                ts += mins_to_next_hour * 60;
            }
        }
        None
    }
}

pub fn valid_cron(expr: &str) -> bool {
    CronSchedule::parse(expr).is_ok()
}

pub fn cron_matches(expr: &str, now: DateTime<Utc>) -> bool {
    CronSchedule::parse(expr)
        .map(|s| s.matches_utc(now))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_cron_accepts_specific_minutes_days_and_weekday_7() {
        assert!(valid_cron("30 2 * * *"));
        assert!(valid_cron("0 0 15 * *"));
        assert!(valid_cron("0 0 * * 7"));
        assert!(valid_cron("*/15 1-5/2 1,15 * 0-7"));
        assert!(valid_cron("5/15 * * * *"));
    }

    #[test]
    fn valid_cron_rejects_out_of_range_and_garbage() {
        for bad in [
            "", "* * * *", "60 * * * *", "0 24 * * *", "0 0 0 * *", "0 0 32 * *", "0 0 * 13 *",
            "0 0 * * 8", "*/0 * * * *", "1-2-3 * * * *", "MON * * * *", "5-1 * * * *", "1,,2 * * * *",
            "99 99 99 99 99",
        ] {
            assert!(!valid_cron(bad), "{bad} 不应通过校验");
        }
    }

    #[test]
    fn step_and_weekday_masks_match_expected_bits() {
        let s = CronSchedule::parse("*/15 * * * 7").unwrap();
        assert!(s.matches_local(0, 12, 10, 6, 0));
        assert!(s.matches_local(45, 12, 10, 6, 0));
        assert!(!s.matches_local(10, 12, 10, 6, 0));
        assert!(!s.matches_local(30, 12, 10, 6, 6));
        assert!(!s.matches_local(0, 12, 10, 6, 1));

        let offset = CronSchedule::parse("5/15 * * * *").unwrap();
        for m in [5, 20, 35, 50] {
            assert!(offset.matches_local(m, 1, 1, 1, 1), "minute {m} should match");
        }
        for m in [0, 15, 30, 45] {
            assert!(!offset.matches_local(m, 1, 1, 1, 1), "minute {m} should not match");
        }
    }

    #[test]
    fn dom_and_dow_follow_standard_cron_union_rule() {
        // 1 日或周一触发（0 分钟 0 小时）
        let s = CronSchedule::parse("0 0 1 * 1").unwrap();
        assert!(s.matches_local(0, 0, 1, 5, 5)); // 周五 1 号命中日
        assert!(s.matches_local(0, 0, 4, 5, 1)); // 4 号周一命中星期
        assert!(!s.matches_local(0, 0, 4, 5, 2)); // 4 号周二均不命中
    }

    #[test]
    fn next_after_finds_future_match_and_terminates_on_impossible_date() {
        let base = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let s = CronSchedule::parse("15 3 * * *").unwrap();
        let nxt = s.next_after(base).unwrap();
        assert!(nxt > base);
        let local_nxt = nxt.with_timezone(&chrono::Local);
        assert_eq!(local_nxt.hour(), 3);
        assert_eq!(local_nxt.minute(), 15);
        assert_eq!(local_nxt.second(), 0);

        // 2026-02-30 不存在；但 dom/dow 规则下 dow 为 *，只按 dom 匹配，2 月无 30 号必返回 None
        let impossible = CronSchedule::parse("0 0 30 2 *").unwrap();
        assert!(impossible.next_after(base).is_none());
    }
}
