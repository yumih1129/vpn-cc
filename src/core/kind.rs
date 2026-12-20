use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CoreKind {
    #[serde(rename = "mihomo")]
    Mihomo,
    #[serde(rename = "xray")]
    Xray,
    #[serde(rename = "sing-box", alias = "singbox")]
    SingBox,
}

impl Default for CoreKind {
    fn default() -> Self {
        Self::Mihomo
    }
}

impl CoreKind {
    pub const ALL: [CoreKind; 3] = [CoreKind::Mihomo, CoreKind::Xray, CoreKind::SingBox];

    pub fn label(self) -> &'static str {
        match self {
            Self::Mihomo => "mihomo",
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Mihomo => "Mihomo",
            Self::Xray => "Xray",
            Self::SingBox => "sing-box",
        }
    }

    pub fn from_label(value: &str) -> Option<Self> {
        let value = value.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|kind| kind.label() == value)
    }

    pub fn file_name(self) -> &'static str {
        match (self, cfg!(windows)) {
            (Self::Mihomo, true) => "mihomo.exe",
            (Self::Mihomo, false) => "mihomo",
            (Self::Xray, true) => "xray.exe",
            (Self::Xray, false) => "xray",
            (Self::SingBox, true) => "sing-box.exe",
            (Self::SingBox, false) => "sing-box",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Mihomo => Self::Xray,
            Self::Xray => Self::SingBox,
            Self::SingBox => Self::Mihomo,
        }
    }

    pub fn previous(self) -> Self {
        match self {
            Self::Mihomo => Self::SingBox,
            Self::Xray => Self::Mihomo,
            Self::SingBox => Self::Xray,
        }
    }
}
