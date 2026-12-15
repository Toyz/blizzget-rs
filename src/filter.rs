use anyhow::{Context, Result};
use regex::{Regex, RegexBuilder};

/// Matches install manifest relative paths against one or more glob or `re:`/`regex:` patterns.
#[derive(Debug, Clone)]
pub struct PathFilter {
    patterns: Vec<Regex>,
}

impl PathFilter {
    pub fn compile(raw_patterns: &[String]) -> Result<Self> {
        let mut patterns = Vec::new();
        for raw in raw_patterns {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let regex = if let Some(re_str) = trimmed
                .strip_prefix("re:")
                .or_else(|| trimmed.strip_prefix("regex:"))
            {
                RegexBuilder::new(re_str)
                    .case_insensitive(true)
                    .build()
                    .with_context(|| format!("invalid regex filter '{trimmed}'"))?
            } else {
                let converted = glob_to_regex(trimmed);
                RegexBuilder::new(&converted)
                    .case_insensitive(true)
                    .build()
                    .with_context(|| format!("invalid glob filter '{trimmed}'"))?
            };
            patterns.push(regex);
        }
        Ok(Self { patterns })
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Returns `true` if no filters were specified or if `path` matches at least one pattern.
    pub fn matches(&self, path: &str) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        let norm = path.replace('\\', "/");
        let norm = norm.trim_start_matches('/');
        self.patterns.iter().any(|re| re.is_match(norm))
    }
}

fn glob_to_regex(glob: &str) -> String {
    let norm = glob.replace('\\', "/");
    let norm = norm.trim_start_matches('/');
    let has_slash = norm.contains('/');

    let mut out = String::new();
    if has_slash {
        out.push('^');
    } else {
        // Basename-friendly match when pattern has no directory separator (e.g. `*.exe`)
        out.push_str("(^|/)");
    }

    let chars: Vec<char> = norm.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    // `**/` matches zero or more directories
                    if i + 2 < chars.len() && chars[i + 2] == '/' {
                        out.push_str("(.*/)?");
                        i += 3;
                        continue;
                    }
                    out.push_str(".*");
                    i += 2;
                } else {
                    out.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                out.push_str("[^/]");
                i += 1;
            }
            c => {
                out.push_str(&regex::escape(&c.to_string()));
                i += 1;
            }
        }
    }

    out.push('$');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_basenames_and_subtrees() {
        let f = PathFilter::compile(&["*.exe".into(), "data/config/**".into()]).unwrap();
        assert!(f.matches("Overwatch.exe"));
        assert!(f.matches("RetailClient/Overwatch.exe"));
        assert!(f.matches("data/config/asset_00003.bin"));
        assert!(f.matches("data/config/sub/deep.json"));
        assert!(!f.matches("data/audio/asset_00000.bin"));
        assert!(!f.matches("Overwatch.exe.bak"));
    }

    #[test]
    fn regex_prefix_matches_properly() {
        let f = PathFilter::compile(&["re:^resources/(maps|levels)/asset_0000[0-9]\\.bin$".into()])
            .unwrap();
        assert!(f.matches("resources/maps/asset_00001.bin"));
        assert!(f.matches("resources/levels/asset_00006.bin"));
        assert!(!f.matches("resources/maps/asset_00010.bin"));
        assert!(!f.matches("data/audio/asset_00000.bin"));
    }
}
