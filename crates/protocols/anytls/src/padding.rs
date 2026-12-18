use std::collections::HashMap;

pub(crate) const DEFAULT: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

#[derive(Clone, Copy)]
pub(crate) enum Step {
    Check,
    Size(u16, u16),
}

impl Step {
    pub(crate) fn size(self) -> Option<usize> {
        match self {
            Self::Check => None,
            Self::Size(min, max) if min == max => Some(usize::from(min)),
            Self::Size(min, max) => Some(usize::from(fastrand::u16(min..max))),
        }
    }

    fn parse(value: &str) -> Option<Self> {
        if value == "c" {
            return Some(Self::Check);
        }
        let (first, last) = value.split_once('-')?;
        let first = first.parse::<u16>().ok()?;
        let last = last.parse::<u16>().ok()?;
        // A step describes an application write before TLS framing.
        if first == 0 || last == 0 {
            return None;
        }
        Some(Self::Size(first.min(last), first.max(last)))
    }
}

pub(crate) struct Scheme {
    pub(crate) digest: String,
    stop: u32,
    steps: HashMap<u32, Vec<Step>>,
}

impl Default for Scheme {
    fn default() -> Self {
        Self::parse(DEFAULT.as_bytes()).expect("valid default AnyTLS padding")
    }
}

impl Scheme {
    pub(crate) fn parse(raw: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(raw).ok()?;
        let mut stop = None;
        let mut steps = HashMap::new();
        for (key, value) in text.lines().filter_map(|line| line.split_once('=')) {
            if key == "stop" {
                stop = value.parse().ok();
            } else if let Ok(index) = key.parse() {
                // Bound the amount one peer-supplied rule can pad a single write.
                steps.insert(
                    index,
                    value.split(',').filter_map(Step::parse).take(16).collect(),
                );
            }
        }
        Some(Self {
            digest: format!("{:x}", md5::compute(raw)),
            stop: stop?,
            steps,
        })
    }

    pub(crate) fn steps(&self, index: u32) -> &[Step] {
        if index >= self.stop {
            return &[];
        }
        self.steps.get(&index).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn authentication_bytes(&self) -> usize {
        self.steps(0)
            .iter()
            .copied()
            .find_map(Step::size)
            .unwrap_or(0)
    }
}
