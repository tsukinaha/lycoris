//! Minimal HLS playlist text parsing (master + media lists).
//!
//! Apple Music serves a master playlist whose variants point at media
//! playlists; a media playlist carries `#EXT-X-KEY:...skd://...` lines and
//! one `#EXT-X-MAP` init segment plus the full-file `EXT-X-BYTERANGE`
//! segment (the download path returns a single byterange media file).

use std::collections::BTreeMap;

/// A `#EXT-X-STREAM-INF` variant.
#[derive(Debug, Clone, PartialEq)]
pub struct Variant {
    pub uri: String,
    /// `CODECS=` attribute (e.g. `alac`, `ec-3`, `mp4a.40.2`).
    pub codecs: String,
    /// `AUDIO=` group name, e.g. `audio-alac-stereo-44100-24`.
    pub audio: String,
    /// `AVERAGE-BANDWIDTH=` (bits/s; 0 when absent).
    pub bandwidth: u64,
    /// `SAMPLE-RATE`/`CHANNELS` from the matched `#EXT-X-MEDIA` group
    /// ("" when the master has no such line).
    pub sample_rate: String,
    pub channels: String,
    /// `BIT-DEPTH` from the matched `#EXT-X-MEDIA` group ("" when
    /// absent — AAC grades carry none).
    pub bit_depth: String,
}

/// The canonical audio grade (the `-V` surface). One type carries every
/// spelling: the CLI name, the variant-selection predicate, the display
/// name, and the sample-format suffix — so the grade family can never
/// drift between layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    /// Apple Lossless (`CODECS=alac`, `audio-alac-*`).
    Alac,
    /// Dolby Atmos (`CODECS=ec-3`, `audio-atmos-*`).
    Ec3,
    /// Legacy AC-3 (`CODECS=ac-3`) — rare on modern catalogs.
    Ac3,
    /// Plain AAC stereo (`mp4a.40.2`, `audio-stereo-*`, no render tag).
    Aac,
    /// AAC binaural spatial render (`audio-*-binaural`).
    AacBinaural,
    /// AAC speaker-downmix render (`audio-*-downmix`).
    AacDownmix,
    /// Legacy low-bitrate HE-AAC (`audio-HE-stereo-*`).
    AacLegacy,
}

impl Grade {
    /// Every grade in preference-display order (the `-V` list).
    pub const ALL: &'static [Grade] = &[
        Grade::Alac,
        Grade::Ec3,
        Grade::Ac3,
        Grade::Aac,
        Grade::AacBinaural,
        Grade::AacDownmix,
        Grade::AacLegacy,
    ];

    /// Canonical CLI name (`-V alac`, `-V aac-binaural`, …).
    pub fn name(self) -> &'static str {
        match self {
            Grade::Alac => "alac",
            Grade::Ec3 => "ec3",
            Grade::Ac3 => "ac3",
            Grade::Aac => "aac",
            Grade::AacBinaural => "aac-binaural",
            Grade::AacDownmix => "aac-downmix",
            Grade::AacLegacy => "aac-legacy",
        }
    }

    /// Parse a `-V` value; accepts the documented aliases.
    pub fn parse(s: &str) -> Option<Grade> {
        match s {
            "alac" | "lossless" => Some(Grade::Alac),
            "ec3" | "atmos" => Some(Grade::Ec3),
            "ac3" => Some(Grade::Ac3),
            "aac" => Some(Grade::Aac),
            "aac-binaural" => Some(Grade::AacBinaural),
            "aac-downmix" => Some(Grade::AacDownmix),
            "aac-legacy" => Some(Grade::AacLegacy),
            _ => None,
        }
    }

    /// Classify a playlist variant into its grade. Order matters inside
    /// the mp4a family: the render/profile tags are checked before the
    /// plain stereo grade so `Aac` never shadows its spatial siblings.
    pub fn of_variant(v: &Variant) -> Grade {
        match v.codecs.as_str() {
            "alac" => Grade::Alac,
            "ec-3" => Grade::Ec3,
            c if c.contains("ac-3") => Grade::Ac3,
            c if c.starts_with("mp4a") => {
                if v.audio.contains("binaural") {
                    Grade::AacBinaural
                } else if v.audio.contains("downmix") {
                    Grade::AacDownmix
                } else if v.audio.contains("HE-") {
                    Grade::AacLegacy
                } else {
                    Grade::Aac
                }
            }
            _ => Grade::Aac,
        }
    }

    /// Does this playlist variant belong to the grade? (Selection
    /// predicate — one source of truth for `select_variant`.)
    pub fn matches(self, v: &Variant) -> bool {
        match self {
            Grade::Alac => v.codecs == "alac",
            Grade::Ec3 => v.codecs == "ec-3" && v.audio.contains("atmos"),
            Grade::Ac3 => v.codecs == "ac-3",
            Grade::Aac => {
                v.codecs == "mp4a.40.2"
                    && !v.audio.contains("binaural")
                    && !v.audio.contains("downmix")
                    && !v.audio.contains("HE-")
            }
            Grade::AacBinaural => v.codecs.starts_with("mp4a") && v.audio.contains("binaural"),
            Grade::AacDownmix => v.codecs.starts_with("mp4a") && v.audio.contains("downmix"),
            Grade::AacLegacy => v.codecs.starts_with("mp4a") && v.audio.contains("HE-"),
        }
    }

    /// The FairPlay key-URI zone this grade's media playlist uses
    /// (`p<flavor>/c22` …). One mapping point for the whole zone
    /// namespace; the template store keys captures by it.
    pub fn zone(self) -> &'static str {
        match self {
            Grade::Alac => SUFFIX_ALAC,
            Grade::Ec3 => SUFFIX_ATMOS,
            Grade::Ac3 => SUFFIX_DEFAULT,
            Grade::Aac | Grade::AacBinaural | Grade::AacDownmix | Grade::AacLegacy => SUFFIX_AAC,
        }
    }

    /// Sample-format suffix for the format line (`s16p` style).
    pub fn sample_suffix(self, bit_depth: &str) -> String {
        match self {
            Grade::Alac if !bit_depth.is_empty() => format!("s{bit_depth}p"),
            _ => "s16p".into(),
        }
    }
}

/// An `#EXT-X-MEDIA` audio rendition group.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MediaGroup {
    pub group_id: String,
    pub name: String,
    pub sample_rate: String,
    pub channels: String,
    pub bit_depth: String,
}

/// Master playlist: variants keyed by URI.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MasterPlaylist {
    pub variants: Vec<Variant>,
    /// `#EXT-X-MEDIA` audio groups keyed by GROUP-ID.
    pub media_groups: Vec<MediaGroup>,
}

/// Media playlist info needed for download+decrypt.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MediaPlaylist {
    /// `#EXT-X-MAP:URI="..."` — init segment (ftyp+moov), possibly with a
    /// BYTERANGE against the same file.
    pub init_uri: Option<String>,
    pub init_byterange: Option<Byterange>,
    /// skd:// key URIs in playlist order (prefetch P000000000 included;
    /// callers skip it).
    pub key_uris: Vec<String>,
    /// Media file URL (single full-file segment for the download path).
    pub media_uri: Option<String>,
    pub media_byterange: Option<Byterange>,
    /// Every EXTINF media segment in order (BYTERANGE against the media
    /// file).  The streaming path fetches these one at a time.
    pub segments: Vec<Segment>,
}

/// Encryption state carried by each segment. `Inherit` means no KEY tag
/// selects a per-segment URI, so FairPlay callers use their per-track key;
/// `Clear` is an explicit METHOD=NONE and must not be decrypted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SegmentEncryption {
    #[default]
    Inherit,
    Encrypted,
    Clear,
}

/// One `#EXTINF` + `#EXT-X-BYTERANGE` + URI triple.  `start` is resolved
/// against the previous segment's end when the playlist omits it (the
/// HLS BYTERANGE rule).
#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    pub uri: String,
    pub byterange: Byterange,
    /// EXTINF duration (seconds) when present.
    pub duration: Option<f64>,
    /// The `#EXT-X-KEY` URI in force for this segment (prefetch
    /// `P000000000` for fragment 0, the per-track key afterwards).
    /// Decryption templates must be switched at the boundaries. This is
    /// `None` for both `Inherit` and `Clear`; `encryption` distinguishes them.
    pub key_uri: Option<String>,
    pub encryption: SegmentEncryption,
}

/// `#EXT-X-BYTERANGE:<n>[@<o>]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Byterange {
    pub len: u64,
    pub start: Option<u64>,
}

/// Key-URI zone suffixes (AMD CodecKeySuffix): the `c<n>` segment of a
/// per-track key URI selects the FairPlay zone — one per grade family
/// (c23 alac, c24 atmos, c22 aac; c6 is the pre-zoning legacy). The
/// template store keys captured material by this zone.
pub const SUFFIX_ALAC: &str = "c23";
pub const SUFFIX_ATMOS: &str = "c24";
pub const SUFFIX_AAC: &str = "c22";
pub const SUFFIX_DEFAULT: &str = "c6";

/// The shared prefetch key URI (not a playable key; used with
/// adamId=0 to fetch the context key for fragment 0).
pub const PREFETCH_URI: &str = "skd://itunes.apple.com/P000000000/s1/e1";

pub fn is_prefetch(uri: &str) -> bool {
    uri == PREFETCH_URI
}

/// FairPlay key routing for one segment. In particular, an absent KEY tag
/// inherits the per-track key while METHOD=NONE bypasses decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FairPlayKeySource {
    Clear,
    PerTrack,
    Prefetch,
}

pub fn fairplay_key_source(segment: &Segment) -> FairPlayKeySource {
    match segment.encryption {
        SegmentEncryption::Clear => FairPlayKeySource::Clear,
        SegmentEncryption::Encrypted if segment.key_uri.as_deref().is_some_and(is_prefetch) => {
            FairPlayKeySource::Prefetch
        }
        SegmentEncryption::Inherit | SegmentEncryption::Encrypted => FairPlayKeySource::PerTrack,
    }
}

/// The CENC key URI: webPlayback playlists carry `#EXT-X-KEY:
/// METHOD=ISO-23001-7,URI="data:;base64,<KID>"` — the KID is the
/// whole `data:` URI the Widevine channel parses.
pub fn cenc_key_uri(media: &MediaPlaylist) -> Option<&str> {
    media
        .key_uris
        .iter()
        .find(|u| u.starts_with("data:"))
        .map(|s| s.as_str())
}

/// One CENC asset the webPlayback endpoint offers a track, as
/// `{"flavor": "<N>:ctrp<suffix>", "URL": "…"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CencAsset {
    /// The flavor tag verbatim, e.g. `28:ctrp256`.
    pub flavor: String,
    pub url: String,
}

/// Rank a `ctrp` flavor tag for "best quality" ordering: the numeric
/// bitrate/quality hint embedded in it (`ctrp256` → 256, `ctrp64` →
/// 64); 0 when the tag carries none. Higher is better.
pub fn cenc_flavor_rank(flavor: &str) -> u32 {
    let tag = flavor.rsplit(':').next().unwrap_or(flavor);
    let digits: String = tag
        .trim_start_matches("ctrp")
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().unwrap_or(0)
}

/// Does this flavor carry the grade the user asked for? Only the AAC
/// family is known to ship CENC (`ctrp*`); the FairPlay-only grades
/// (`alac`, `ec3`, `ac3`) match no CENC asset, so a request for them
/// falls through to the best asset offered rather than failing.
pub fn cenc_flavor_matches(flavor: &str, want: &str) -> bool {
    let is_aac = |g: Grade| {
        matches!(
            g,
            Grade::Aac | Grade::AacBinaural | Grade::AacDownmix | Grade::AacLegacy
        )
    };
    match Grade::parse(want) {
        Some(g) => is_aac(g) && flavor.contains("ctrp"),
        None => flavor == want,
    }
}

/// Pick the webPlayback asset for a track: the best `ctrp` flavor that
/// matches `want` (the `-V` grade name), else the highest-ranked `ctrp`
/// asset regardless. A flavor list without any `ctrp` asset yields
/// `None` — nothing here is Widevine-decryptable.
pub fn select_cenc_asset<'a>(assets: &'a [CencAsset], want: Option<&str>) -> Option<&'a CencAsset> {
    let best = || {
        assets
            .iter()
            .filter(|a| a.flavor.contains("ctrp"))
            .max_by_key(|a| cenc_flavor_rank(&a.flavor))
    };
    let Some(w) = want else {
        return best();
    };
    assets
        .iter()
        .filter(|a| cenc_flavor_matches(&a.flavor, w))
        .max_by_key(|a| cenc_flavor_rank(&a.flavor))
        .or_else(best)
}

#[cfg(test)]
mod cenc_flavor_tests {
    use super::*;

    fn assets(tags: &[&str]) -> Vec<CencAsset> {
        tags.iter()
            .map(|t| CencAsset {
                flavor: t.to_string(),
                url: format!("https://x/{t}.m3u8"),
            })
            .collect()
    }

    #[test]
    fn default_picks_the_highest_ctrp_bitrate() {
        let a = assets(&["63:ctrp64", "28:ctrp256", "1:cyrlba"]);
        let pick = select_cenc_asset(&a, None).unwrap();
        assert_eq!(pick.flavor, "28:ctrp256");
    }

    #[test]
    fn aac_preference_keeps_the_best_aac_and_skips_non_ctrp() {
        let a = assets(&["63:ctrp64", "1:cyrlba", "28:ctrp256"]);
        assert_eq!(
            select_cenc_asset(&a, Some("aac")).unwrap().flavor,
            "28:ctrp256"
        );
        assert_eq!(
            select_cenc_asset(&a, Some("aac-binaural")).unwrap().flavor,
            "28:ctrp256"
        );
    }

    /// A FairPlay-only grade cannot be served by the Widevine channel:
    /// the request degrades to the best CENC asset instead of failing.
    #[test]
    fn lossless_preference_degrades_to_the_best_ctrp() {
        let a = assets(&["63:ctrp64", "28:ctrp256"]);
        assert_eq!(
            select_cenc_asset(&a, Some("alac")).unwrap().flavor,
            "28:ctrp256"
        );
        assert_eq!(
            select_cenc_asset(&a, Some("ec3")).unwrap().flavor,
            "28:ctrp256"
        );
    }

    #[test]
    fn no_ctrp_asset_means_no_cenc_playback() {
        assert!(select_cenc_asset(&assets(&["1:cyrlba", "2:szbl"]), Some("aac")).is_none());
        assert!(select_cenc_asset(&[], None).is_none());
    }

    #[test]
    fn rank_reads_the_bitrate_hint() {
        assert_eq!(cenc_flavor_rank("28:ctrp256"), 256);
        assert_eq!(cenc_flavor_rank("63:ctrp64"), 64);
        assert_eq!(cenc_flavor_rank("1:cyrlba"), 0);
    }
}

/// The per-track key URI: the first non-prefetch `skd://` URI in the
/// media playlist (Go reference: fragment 1's KEY line).
pub fn song_key_uri(media: &MediaPlaylist) -> Option<&str> {
    // The per-track FairPlay key: the first non-prefetch `skd://` URI.
    // `data:` URIs (CENC WRM headers / pssh boxes) ride the same
    // key_uris list but are not key-server material — never select
    // them. Tracks keyed entirely by the shared prefetch URI fall
    // back to it: the prefetch template decrypts those on its own.
    media
        .key_uris
        .iter()
        .find(|k| k.starts_with("skd") && !is_prefetch(k))
        .or_else(|| media.key_uris.iter().find(|k| is_prefetch(k)))
        .map(|s| s.as_str())
}

fn attr_map(attrs: &str) -> BTreeMap<&str, &str> {
    let mut map = BTreeMap::new();
    let mut rest = attrs;
    while let Some(pos) = rest.find('=') {
        let key = rest[..pos].trim();
        rest = &rest[pos + 1..];
        let value = if let Some(stripped) = rest.strip_prefix('"') {
            let end = stripped.find('"').unwrap_or(stripped.len());
            let v = &stripped[..end];
            rest = &stripped[(end + 1).min(stripped.len())..];
            v
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            let v = &rest[..end];
            rest = &rest[end..];
            v
        };
        map.insert(key, value);
        let next = rest.find(',').map(|p| p + 1).unwrap_or(rest.len());
        rest = &rest[next..];
    }
    map
}

fn parse_byterange(spec: &str) -> Option<Byterange> {
    let mut parts = spec.splitn(2, '@');
    let len = parts.next()?.trim().parse().ok()?;
    let start = parts.next().and_then(|s| s.trim().parse().ok());
    Some(Byterange { len, start })
}

/// Parse a master playlist body.
pub fn parse_master(text: &str) -> MasterPlaylist {
    let mut variants = Vec::new();
    let mut groups: Vec<MediaGroup> = Vec::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if let Some(attrs) = line.strip_prefix("#EXT-X-MEDIA:") {
            let map = attr_map(attrs);
            let g = MediaGroup {
                group_id: map.get("GROUP-ID").copied().unwrap_or("").to_string(),
                name: map.get("NAME").copied().unwrap_or("").to_string(),
                sample_rate: map.get("SAMPLE-RATE").copied().unwrap_or("").to_string(),
                channels: map.get("CHANNELS").copied().unwrap_or("").to_string(),
                bit_depth: map.get("BIT-DEPTH").copied().unwrap_or("").to_string(),
            };
            if !g.group_id.is_empty() {
                groups.push(g);
            }
            continue;
        }
        if let Some(attrs) = line.strip_prefix("#EXT-X-STREAM-INF:") {
            let map = attr_map(attrs);
            let audio = map.get("AUDIO").copied().unwrap_or("");
            let codecs = map.get("CODECS").copied().unwrap_or("");
            let bandwidth = map
                .get("AVERAGE-BANDWIDTH")
                .or_else(|| map.get("BANDWIDTH"))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let g = groups
                .iter()
                .find(|g| g.group_id == audio)
                .cloned()
                .unwrap_or_default();
            if let Some(uri) = lines.next() {
                if !uri.is_empty() && !uri.starts_with('#') {
                    variants.push(Variant {
                        uri: uri.to_string(),
                        codecs: codecs.to_string(),
                        audio: audio.to_string(),
                        bandwidth,
                        sample_rate: g.sample_rate,
                        channels: g.channels,
                        bit_depth: g.bit_depth,
                    });
                }
            }
        }
    }
    MasterPlaylist {
        variants,
        media_groups: groups,
    }
}

/// Parse a media playlist body.
pub fn parse_media(text: &str) -> MediaPlaylist {
    let mut out = MediaPlaylist::default();
    let mut pending_br: Option<Byterange> = None;
    let mut pending_dur: Option<f64> = None;
    let mut current_key: Option<String> = None;
    let mut current_encryption = SegmentEncryption::Inherit;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("#EXT-X-KEY:") {
            let map = attr_map(rest);
            if map.get("METHOD").copied() == Some("NONE") {
                current_key = None;
                current_encryption = SegmentEncryption::Clear;
                continue;
            }
            if let Some(uri) = map.get("URI") {
                // skd:// — FairPlay streamingkeydelivery. Apple's
                // sample-AES masters stack several KEY lines per zone:
                // the skd:// line carries the decrypt identity, the
                // trailing `data:` lines (WRM header, pssh box) are
                // companion metadata for other DRM systems — they do
                // NOT start a new zone and must not displace the
                // segment's FairPlay key. Record them in key_uris for
                // diagnostics, but only skd:// URIs move the zone
                // boundary.
                if !out.key_uris.iter().any(|k| k == uri) {
                    out.key_uris.push(uri.to_string());
                }
                current_encryption = SegmentEncryption::Encrypted;
                if uri.starts_with("skd") {
                    current_key = Some(uri.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("#EXT-X-MAP:") {
            let map = attr_map(rest);
            out.init_uri = map.get("URI").map(|s| s.to_string());
            out.init_byterange = map.get("BYTERANGE").and_then(|s| parse_byterange(s));
        } else if let Some(rest) = line.strip_prefix("#EXT-X-BYTERANGE:") {
            let br = parse_byterange(rest);
            // The BYTERANGE right after EXT-X-MAP belongs to the init
            // segment; later ones belong to media segments.  Distinguish by
            // the line that follows: the parser is sequential, so a
            // BYTERANGE is "for init" only before any EXTINF has been seen.
            if pending_dur.is_none() && out.init_uri.is_some() && out.init_byterange.is_none() {
                out.init_byterange = br;
            } else {
                pending_br = br;
            }
        } else if let Some(rest) = line.strip_prefix("#EXTINF:") {
            let dur: f64 = rest
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .parse()
                .unwrap_or(0.0);
            pending_dur = Some(dur);
        } else if !line.is_empty() && !line.starts_with('#') {
            // Segment URI line (after its tags).  The first URI doubles as
            // the media file for the download path; BYTERANGE segments are
            // collected for the streaming path.  A media segment without a
            // BYTERANGE (rare single-file lists) keeps the old shape:
            // media_uri only, no segments.
            if out.init_uri.is_some() && out.media_uri.is_none() {
                out.media_uri = Some(line.to_string());
            }
            if let Some(br) = pending_br.take() {
                if out.media_byterange.is_none() {
                    // The download path reads the whole media span via the
                    // first segment's range (span end == start+len of the
                    // last segment; callers that need the full span use
                    // segments instead).
                    out.media_byterange = Some(br);
                }
                out.segments.push(Segment {
                    uri: line.to_string(),
                    byterange: br,
                    duration: pending_dur.take(),
                    key_uri: current_key.clone(),
                    encryption: current_encryption,
                });
            }
            pending_dur = None;
        }
    }
    out
}

/// Resolve each segment's implicit `start` (BYTERANGE without `@offset`)
/// against the previous segment's end — the HLS spec's rule for
/// consecutive BYTERANGE segments sharing one resource.
pub fn resolve_segment_starts(media: &mut MediaPlaylist, init_len: u64) {
    let mut cursor = init_len;
    for seg in &mut media.segments {
        let start = seg.byterange.start.unwrap_or(cursor);
        seg.byterange.start = Some(start);
        cursor = start + seg.byterange.len;
    }
}

/// Join a playlist-relative URI against its base URL (RFC 3986 subset:
/// absolute-path, relative-path and already-absolute URIs).
pub fn resolve(base: &str, uri: &str) -> String {
    if uri.contains("://") {
        return uri.to_string();
    }
    let (scheme, rest) = base.split_once("://").unwrap_or(("", base));
    let (host, path) = match rest.find('/') {
        Some(p) => (&rest[..p], &rest[p + 1..]),
        None => (rest, ""),
    };
    let dir = match path.rfind('/') {
        Some(p) => &path[..=p], // keeps trailing '/'
        None => "/",
    };
    let joined_path = if uri.starts_with('/') {
        uri.to_string()
    } else {
        // dir is "/" (root) or "seg/…/" with a trailing slash; build the
        // full path, collapsing any accidental double slash.
        format!("/{dir}{uri}").replace("//", "/")
    };
    format!("{scheme}://{host}{joined_path}")
}

/// Select the best variant for a grade preference, ranked by sample rate,
/// bit depth, bandwidth, and finally any numeric hint in the AUDIO group name.
/// Unknown `-V` values fall back to a substring match against the
/// codecs/group names (escape hatch for exotic renditions), then to the
/// highest-ranked variant of any kind.
pub fn select_variant<'a>(master: &'a MasterPlaylist, want: Option<&str>) -> Option<&'a Variant> {
    let pick = |pred: &dyn Fn(&Variant) -> bool| {
        master
            .variants
            .iter()
            .filter(|v| pred(v))
            .max_by_key(|v| variant_rank(v))
    };
    let fallback = || master.variants.iter().max_by_key(|v| variant_rank(v));
    match want {
        Some(name) => match Grade::parse(name) {
            Some(g) => pick(&|v| g.matches(v)).or_else(fallback),
            // Unknown name: keep the legacy substring escape hatch.
            None => pick(&|v| v.codecs == name || v.audio.contains(name)).or_else(fallback),
        },
        // No preference: the default grade (alac), falling back to the
        // best variant of any kind when the track has none.
        None => pick(&|v| Grade::Alac.matches(v)).or_else(fallback),
    }
}

/// Ranking key for selecting the highest-quality variant within a grade:
/// `(sample_rate, bit_depth, bandwidth, largest numeric token in AUDIO group)`.
fn variant_rank(v: &Variant) -> (u64, u64, u64, u64) {
    let sr = v.sample_rate.trim().parse::<u64>().unwrap_or(0);
    let bd = v.bit_depth.trim().parse::<u64>().unwrap_or(0);
    let hint = parse_bitrate_hint(&v.audio);
    (sr, bd, v.bandwidth, hint)
}

/// Extract the largest numeric hint (sample rate / bitrate) from an AUDIO group
/// id such as `audio-alac-stereo-88200-24` → 88200 (not 24).
fn parse_bitrate_hint(audio: &str) -> u64 {
    audio
        .split('-')
        .filter_map(|p| p.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}
#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "#EXTM3U\n\
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"alac\",NAME=\"ALAC\",DEFAULT=YES\n\
#EXT-X-STREAM-INF:BANDWIDTH=412000,CODECS=\"alac\",AUDIO=\"alac\"\n\
b2/alac.m3u8\n\
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aac\",NAME=\"AAC\"\n\
#EXT-X-STREAM-INF:BANDWIDTH=254000,CODECS=\"mp4a.40.2\",AUDIO=\"aac\"\n\
b2/aac.m3u8\n";

    const MEDIA: &str = "#EXTM3U\n\
#EXT-X-TARGETDURATION:236\n\
#EXT-X-VERSION:6\n\
#EXT-X-KEY:METHOD=SAMPLE-AES,KEYFORMAT=\"com.apple.streamingkeydelivery\",KEYFORMATVERSIONS=\"1\",URI=\"skd://itunes.apple.com/P000000000/s1/e1\"\n\
#EXT-X-MAP:URI=\"..%2Fa9%2Fv4%2F06%2Fbb%2Fxyz.m4a\",BYTERANGE=\"743@0\"\n\
#EXTINF:236.27,\n\
#EXT-X-BYTERANGE:93901334@743\n\
..%2Fa9%2Fv4%2F06%2Fbb%2Fxyz.m4a\n\
#EXT-X-KEY:METHOD=SAMPLE-AES,KEYFORMAT=\"com.apple.streamingkeydelivery\",KEYFORMATVERSIONS=\"1\",URI=\"skd://itunes.apple.com/P1440868899/1c23/s1/e1\"\n\
#EXTINF:1,\n\
#EXT-X-ENDLIST\n";

    #[test]
    fn master_variants() {
        let m = parse_master(MASTER);
        assert_eq!(m.variants.len(), 2);
        assert_eq!(m.variants[0].codecs, "alac");
        assert_eq!(m.variants[0].uri, "b2/alac.m3u8");
        let sel = select_variant(&m, None).unwrap();
        assert_eq!(sel.uri, "b2/alac.m3u8");
        assert_eq!(select_variant(&m, Some("aac")).unwrap().uri, "b2/aac.m3u8");
    }

    #[test]
    fn media_playlist_shape() {
        let p = parse_media(MEDIA);
        assert_eq!(
            p.init_uri.as_deref(),
            Some("..%2Fa9%2Fv4%2F06%2Fbb%2Fxyz.m4a")
        );
        assert_eq!(
            p.init_byterange,
            Some(Byterange {
                len: 743,
                start: Some(0)
            })
        );
        assert_eq!(
            p.media_byterange,
            Some(Byterange {
                len: 93901334,
                start: Some(743)
            })
        );
        assert_eq!(
            p.media_uri.as_deref(),
            Some("..%2Fa9%2Fv4%2F06%2Fbb%2Fxyz.m4a")
        );
        // Prefetch key first, real key second; both collected in order.
        assert_eq!(p.key_uris.len(), 2);
        assert!(is_prefetch(&p.key_uris[0]));
        assert_eq!(
            p.key_uris[1],
            "skd://itunes.apple.com/P1440868899/1c23/s1/e1"
        );
        // The song key is the first non-prefetch URI (Go: fragment 1's key).
        assert_eq!(
            song_key_uri(&p),
            Some("skd://itunes.apple.com/P1440868899/1c23/s1/e1")
        );
    }

    #[test]
    fn method_none_is_clear_and_absent_key_inherits_per_track() {
        let encrypted_then_clear = parse_media(
            "#EXTM3U\n\
#EXT-X-MAP:URI=\"media.m4a\",BYTERANGE=\"8@0\"\n\
#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://itunes.apple.com/P000000000/s1/e1\"\n\
#EXTINF:1,\n\
#EXT-X-BYTERANGE:16@8\n\
media.m4a\n\
#EXT-X-KEY:METHOD=NONE\n\
#EXTINF:1,\n\
#EXT-X-BYTERANGE:16@24\n\
media.m4a\n",
        );
        assert_eq!(encrypted_then_clear.segments.len(), 2);
        assert_eq!(
            encrypted_then_clear.segments[0].encryption,
            SegmentEncryption::Encrypted
        );
        assert_eq!(
            fairplay_key_source(&encrypted_then_clear.segments[0]),
            FairPlayKeySource::Prefetch
        );
        assert_eq!(
            encrypted_then_clear.segments[1].encryption,
            SegmentEncryption::Clear
        );
        assert_eq!(encrypted_then_clear.segments[1].key_uri, None);
        assert_eq!(
            fairplay_key_source(&encrypted_then_clear.segments[1]),
            FairPlayKeySource::Clear
        );

        let no_key = parse_media(
            "#EXTM3U\n\
#EXT-X-MAP:URI=\"media.m4a\",BYTERANGE=\"8@0\"\n\
#EXTINF:1,\n\
#EXT-X-BYTERANGE:16@8\n\
media.m4a\n",
        );
        assert_eq!(no_key.segments[0].encryption, SegmentEncryption::Inherit);
        assert_eq!(no_key.segments[0].key_uri, None);
        assert_eq!(
            fairplay_key_source(&no_key.segments[0]),
            FairPlayKeySource::PerTrack
        );
    }

    #[test]
    fn select_variant_prefers_hires_alac_over_48k() {
        let m = parse_master(
            "#EXTM3U\n\
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio-alac-stereo-48000-24\",NAME=\"ALAC 48k\",SAMPLE-RATE=48000,BIT-DEPTH=24\n\
#EXT-X-STREAM-INF:BANDWIDTH=1785000,CODECS=\"alac\",AUDIO=\"audio-alac-stereo-48000-24\"\n\
48k.m3u8\n\
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio-alac-stereo-88200-24\",NAME=\"ALAC 88.2k\",SAMPLE-RATE=88200,BIT-DEPTH=24\n\
#EXT-X-STREAM-INF:BANDWIDTH=2916000,CODECS=\"alac\",AUDIO=\"audio-alac-stereo-88200-24\"\n\
88k.m3u8\n\
#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"audio-alac-stereo-192000-24\",NAME=\"ALAC 192k\",SAMPLE-RATE=192000,BIT-DEPTH=24\n\
#EXT-X-STREAM-INF:BANDWIDTH=6100000,CODECS=\"alac\",AUDIO=\"audio-alac-stereo-192000-24\"\n\
192k.m3u8\n",
        );
        let picked = select_variant(&m, Some("alac")).unwrap();
        assert_eq!(picked.uri, "192k.m3u8");
    }

    #[test]
    fn url_resolution() {
        let base = "https://a.example.com/path/sub/playlist.m3u8";
        assert_eq!(
            resolve(base, "b2/alac.m3u8"),
            "https://a.example.com/path/sub/b2/alac.m3u8"
        );
        assert_eq!(
            resolve(base, "/abs/file.m4a"),
            "https://a.example.com/abs/file.m4a"
        );
        assert_eq!(
            resolve(base, "https://other.example.com/x.m3u8"),
            "https://other.example.com/x.m3u8"
        );
        assert_eq!(
            resolve(base, "..%2Fa9%2Fxyz.m4a"),
            "https://a.example.com/path/sub/..%2Fa9%2Fxyz.m4a"
        );
    }
}
