//! Apple Music TTML 解析器（支持逐字定时 `<span>`、逐行定时 `<p>`、内嵌/元数据翻译与注音）。

use std::collections::HashMap;
use std::time::Duration;

use quick_xml::{Reader, escape::unescape, events::Event};

use crate::{LyricLine, LyricWord, trim_lyric_text};

pub(crate) fn is_ttml(raw: &str) -> bool {
    let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
    trimmed.starts_with("<tt") || (trimmed.starts_with("<?xml") && trimmed.contains("<tt"))
}

pub(crate) struct ParsedTtml {
    pub lines: Vec<LyricLine>,
    pub romanized_lines: Vec<LyricLine>,
    pub synced: bool,
}

/// 解析 Apple Music TTML（逐字、逐行或无时间戳纯文本），同时提取内嵌及 `<iTunesMetadata>` 中的翻译与注音。
pub(crate) fn parse_ttml(raw: &str) -> ParsedTtml {
    let mut reader = Reader::from_str(raw);
    reader.config_mut().trim_text(false);

    let mut lines: Vec<LyricLine> = Vec::new();
    let mut line_keys: Vec<Option<String>> = Vec::new();
    let mut meta_translations: HashMap<String, String> = HashMap::new();
    let mut meta_transliterations: HashMap<String, LyricLine> = HashMap::new();
    let mut explicit_unsynced = false;
    let mut has_timing = false;

    // 元数据状态
    let mut in_translations = false;
    let mut in_transliterations = false;
    let mut active_meta_key: Option<String> = None;
    let mut active_meta_text = String::new();
    let mut active_meta_words: Vec<LyricWord> = Vec::new();
    let mut active_meta_span: Option<(Duration, Duration)> = None;

    // 正文 <p> 状态
    let mut in_p = false;
    let mut p_start = Duration::ZERO;
    let mut p_key: Option<String> = None;
    let mut p_text = String::new();
    let mut p_words: Vec<LyricWord> = Vec::new();
    let mut p_inline_translation = String::new();
    let mut p_inline_roman = String::new();
    // 嵌套 span 栈：(role, timing)
    let mut span_stack: Vec<(SpanRole, Option<(Duration, Duration)>)> = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let raw_name = e.name();
                let name = local_name(raw_name.as_ref());
                match name {
                    b"tt" => {
                        if let Some(timing) = get_attr_local(&reader, e, b"timing")
                            && timing.trim().eq_ignore_ascii_case("none")
                        {
                            explicit_unsynced = true;
                        }
                    }
                    b"translations" => in_translations = true,
                    b"transliterations" => in_transliterations = true,
                    b"text" if in_translations || in_transliterations => {
                        active_meta_key = get_attr(&reader, e, b"for");
                        active_meta_text.clear();
                        active_meta_words.clear();
                        active_meta_span = None;
                    }
                    b"span" if active_meta_key.is_some() && in_transliterations => {
                        let begin = get_attr(&reader, e, b"begin").and_then(|v| parse_ttml_time(&v));
                        let end = get_attr(&reader, e, b"end").and_then(|v| parse_ttml_time(&v));
                        active_meta_span = begin.zip(end);
                    }
                    b"p" if !in_translations && !in_transliterations => {
                        let begin =
                            get_attr(&reader, e, b"begin").and_then(|v| parse_ttml_time(&v));
                        if begin.is_some() {
                            has_timing = true;
                        }
                        in_p = true;
                        p_start = begin.unwrap_or(Duration::ZERO);
                        p_key = get_attr_local(&reader, e, b"key");
                        p_text.clear();
                        p_words.clear();
                        p_inline_translation.clear();
                        p_inline_roman.clear();
                        span_stack.clear();
                    }
                    b"br" if in_p => {
                        flush_p_line(
                            &mut lines,
                            &mut line_keys,
                            p_start,
                            p_key.clone(),
                            &mut p_text,
                            &mut p_words,
                            &mut p_inline_translation,
                        );
                    }
                    b"span" if in_p => {
                        let role = match get_attr_local(&reader, e, b"role").as_deref() {
                            Some("x-translation") => SpanRole::Translation,
                            Some("x-roman") => SpanRole::Roman,
                            Some("x-bg") => SpanRole::Background,
                            _ => SpanRole::Normal,
                        };
                        let begin = get_attr(&reader, e, b"begin").and_then(|v| parse_ttml_time(&v));
                        let end = get_attr(&reader, e, b"end").and_then(|v| parse_ttml_time(&v));
                        if role == SpanRole::Normal && begin.is_some() {
                            has_timing = true;
                        }
                        span_stack.push((role, begin.zip(end)));
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                let raw_name = e.name();
                if local_name(raw_name.as_ref()) == b"br" && in_p {
                    flush_p_line(
                        &mut lines,
                        &mut line_keys,
                        p_start,
                        p_key.clone(),
                        &mut p_text,
                        &mut p_words,
                        &mut p_inline_translation,
                    );
                }
            }
            Ok(Event::Text(ref e)) => {
                let Ok(decoded) = reader.decoder().decode(e.as_ref()) else {
                    continue;
                };
                let text = unescape(&decoded)
                    .map(|cow| cow.into_owned())
                    .unwrap_or_else(|_| decoded.into_owned());
                if active_meta_key.is_some() {
                    if in_translations {
                        active_meta_text.push_str(&text);
                    } else if in_transliterations {
                        if let Some((start, end)) = active_meta_span {
                            let start_idx = active_meta_text.len();
                            active_meta_text.push_str(&text);
                            let end_idx = active_meta_text.len();
                            if start_idx < end_idx {
                                active_meta_words.push(LyricWord {
                                    range: start_idx..end_idx,
                                    start,
                                    end,
                                    ruby: None,
                                });
                            }
                        } else {
                            active_meta_text.push_str(&text);
                        }
                    }
                } else if in_p {
                    let top_role = span_stack
                        .iter()
                        .rev()
                        .map(|(role, _)| *role)
                        .find(|r| *r != SpanRole::Normal)
                        .unwrap_or(SpanRole::Normal);
                    match top_role {
                        SpanRole::Translation => p_inline_translation.push_str(&text),
                        SpanRole::Roman => p_inline_roman.push_str(&text),
                        SpanRole::Background => {
                            // 跳过背景和声文本，避免与主唱逐字高亮混排。
                        }
                        SpanRole::Normal => {
                            let timing = span_stack.last().and_then(|(_, timing)| *timing);
                            if let Some((start, end)) = timing {
                                let range_start = p_text.len();
                                p_text.push_str(&text);
                                let range_end = p_text.len();
                                if range_start < range_end {
                                    p_words.push(LyricWord {
                                        range: range_start..range_end,
                                        start,
                                        end,
                                        ruby: None,
                                    });
                                }
                            } else {
                                // 保留 <span> 之间的单个空格，过滤排版缩进换行。
                                let normalized = collapse_inter_span_whitespace(&text);
                                if !normalized.is_empty() {
                                    p_text.push_str(&normalized);
                                }
                            }
                        }
                    }
                }
            }
            Ok(Event::End(ref e)) => {
                let raw_name = e.name();
                let name = local_name(raw_name.as_ref());
                match name {
                    b"translations" => in_translations = false,
                    b"transliterations" => in_transliterations = false,
                    b"span" if active_meta_key.is_some() && in_transliterations => {
                        active_meta_span = None;
                    }
                    b"text" if active_meta_key.is_some() => {
                        if let Some(key) = active_meta_key.take() {
                            if in_translations {
                                let trimmed = active_meta_text.trim();
                                if !trimmed.is_empty() {
                                    meta_translations.insert(key, trimmed.to_owned());
                                }
                            } else if in_transliterations {
                                let (trimmed_text, trimmed_words) = trim_lyric_text(
                                    std::mem::take(&mut active_meta_text),
                                    std::mem::take(&mut active_meta_words),
                                );
                                if !trimmed_text.is_empty() {
                                    let start = trimmed_words
                                        .first()
                                        .map(|w| w.start)
                                        .unwrap_or(Duration::ZERO);
                                    meta_transliterations.insert(
                                        key,
                                        LyricLine {
                                            start,
                                            text: trimmed_text,
                                            words: trimmed_words,
                                            translation: None,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    b"span" if in_p => {
                        span_stack.pop();
                    }
                    b"p" if in_p => {
                        in_p = false;
                        flush_p_line(
                            &mut lines,
                            &mut line_keys,
                            p_start,
                            p_key.take(),
                            &mut p_text,
                            &mut p_words,
                            &mut p_inline_translation,
                        );
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    let mut romanized_lines = Vec::new();
    for (line, key) in lines.iter_mut().zip(line_keys) {
        if let Some(key) = key {
            if line.translation.is_none()
                && let Some(trans) = meta_translations.get(&key)
            {
                line.translation = Some(trans.clone());
            }
            if let Some(mut roma) = meta_transliterations.remove(&key) {
                roma.start = line.start;
                romanized_lines.push(roma);
            }
        }
    }

    let synced = has_timing && !explicit_unsynced;
    if synced {
        lines.sort_by_key(|line| line.start);
        romanized_lines.sort_by_key(|line| line.start);
    }

    ParsedTtml {
        lines,
        romanized_lines,
        synced,
    }
}

fn flush_p_line(
    lines: &mut Vec<LyricLine>,
    line_keys: &mut Vec<Option<String>>,
    start: Duration,
    key: Option<String>,
    p_text: &mut String,
    p_words: &mut Vec<LyricWord>,
    p_inline_translation: &mut String,
) {
    let (text, words) = trim_lyric_text(std::mem::take(p_text), std::mem::take(p_words));
    let inline_trans_raw = std::mem::take(p_inline_translation);
    if !text.is_empty() {
        let inline_trans = inline_trans_raw.trim();
        let translation = (!inline_trans.is_empty()).then(|| inline_trans.to_owned());
        lines.push(LyricLine {
            start,
            text,
            words,
            translation,
        });
        line_keys.push(key);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpanRole {
    Normal,
    Translation,
    Roman,
    Background,
}

fn local_name(raw: &[u8]) -> &[u8] {
    match raw.iter().rposition(|&b| b == b':') {
        Some(pos) => &raw[pos + 1..],
        None => raw,
    }
}

fn get_attr(reader: &Reader<&[u8]>, e: &quick_xml::events::BytesStart<'_>, key: &[u8]) -> Option<String> {
    for attr in e.attributes().flatten() {
        if attr.key.as_ref() == key {
            let decoded = reader.decoder().decode(attr.value.as_ref()).ok()?;
            return unescape(&decoded).ok().map(|s| s.into_owned());
        }
    }
    None
}

fn get_attr_local(
    reader: &Reader<&[u8]>,
    e: &quick_xml::events::BytesStart<'_>,
    local: &[u8],
) -> Option<String> {
    for attr in e.attributes().flatten() {
        if local_name(attr.key.as_ref()) == local {
            let decoded = reader.decoder().decode(attr.value.as_ref()).ok()?;
            return unescape(&decoded).ok().map(|s| s.into_owned());
        }
    }
    None
}

fn collapse_inter_span_whitespace(text: &str) -> String {
    if text.chars().all(char::is_whitespace) {
        if text.contains('\n') || text.contains('\r') {
            String::new()
        } else {
            " ".to_owned()
        }
    } else {
        text.replace(['\r', '\n'], " ")
    }
}

/// 解析 TTML 时间戳：`HH:MM:SS.mmm`、`MM:SS.mmm`、`SS.mmm`、`36.815s`、`MM:SS`。
pub(crate) fn parse_ttml_time(raw: &str) -> Option<Duration> {
    let trimmed = raw.trim();
    let without_s = trimmed.strip_suffix('s').unwrap_or(trimmed);
    let parts: Vec<&str> = without_s.split(':').collect();
    let (hours, minutes, seconds) = match parts.as_slice() {
        [sec] => (0u64, 0u64, sec.parse::<f64>().ok()?),
        [min, sec] => (0u64, min.parse::<u64>().ok()?, sec.parse::<f64>().ok()?),
        [hr, min, sec] => (
            hr.parse::<u64>().ok()?,
            min.parse::<u64>().ok()?,
            sec.parse::<f64>().ok()?,
        ),
        _ => return None,
    };
    if !seconds.is_finite() || seconds < 0.0 {
        return None;
    }
    let total_ms = hours
        .checked_mul(3_600_000)?
        .checked_add(minutes.checked_mul(60_000)?)?
        .checked_add((seconds * 1000.0).round() as u64)?;
    Some(Duration::from_millis(total_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ttml_timestamps() {
        assert_eq!(parse_ttml_time("00:36.815"), Some(Duration::from_millis(36_815)));
        assert_eq!(parse_ttml_time("1:02:03.456"), Some(Duration::from_millis(3_723_456)));
        assert_eq!(parse_ttml_time("36.815s"), Some(Duration::from_millis(36_815)));
        assert_eq!(parse_ttml_time("12.5"), Some(Duration::from_millis(12_500)));
        assert_eq!(parse_ttml_time("garbage"), None);
    }

    #[test]
    fn parses_apple_syllable_ttml_with_spaces_and_metadata_translation() {
        let ttml = r#"<?xml version="1.0" encoding="UTF-8"?>
<tt xmlns="http://www.w3.org/ns/ttml" xmlns:itunes="http://music.apple.com/lyric-ttml-internal" xmlns:ttm="http://www.w3.org/ns/ttml#metadata">
  <head>
    <metadata>
      <iTunesMetadata>
        <translations>
          <translation type="subtitle" xml:lang="zh-Hans">
            <text for="L1">你好世界</text>
          </translation>
        </translations>
      </iTunesMetadata>
    </metadata>
  </head>
  <body>
    <div>
      <p begin="00:01.000" end="00:03.000" itunes:key="L1">
        <span begin="00:01.000" end="00:01.500">Hello</span> <span begin="00:01.600" end="00:02.400">world</span>
        <span ttm:role="x-bg"><span begin="00:02.500" end="00:03.000">(yeah)</span></span>
      </p>
      <p begin="00:04.250" end="00:06.000" itunes:key="L2">Line only</p>
    </div>
  </body>
</tt>"#;

        let parsed = parse_ttml(ttml);
        assert_eq!(parsed.lines.len(), 2);

        let first = &parsed.lines[0];
        assert_eq!(first.start, Duration::from_millis(1_000));
        assert_eq!(first.text, "Hello world");
        assert_eq!(first.translation.as_deref(), Some("你好世界"));
        assert_eq!(first.words.len(), 2);
        assert_eq!(&first.text[first.words[0].range.clone()], "Hello");
        assert_eq!(first.words[0].start, Duration::from_millis(1_000));
        assert_eq!(first.words[0].end, Duration::from_millis(1_500));
        assert_eq!(&first.text[first.words[1].range.clone()], "world");
        assert_eq!(first.words[1].start, Duration::from_millis(1_600));
        assert_eq!(first.words[1].end, Duration::from_millis(2_400));

        let second = &parsed.lines[1];
        assert_eq!(second.start, Duration::from_millis(4_250));
        assert_eq!(second.text, "Line only");
        assert!(second.words.is_empty());
        assert!(parsed.synced);
    }

    #[test]
    fn parses_apple_unsynced_ttml_without_timestamps() {
        let ttml = r#"<?xml version="1.0" encoding="UTF-8"?>
<tt xmlns="http://www.w3.org/ns/ttml" xmlns:itunes="http://music.apple.com/lyric-ttml-internal" itunes:timing="None">
  <body>
    <div>
      <p>白き翼を広げて</p>
      <p>夜空へ舞い上がる<br/>風を越えて</p>
      <p>永遠の彼方へ</p>
    </div>
  </body>
</tt>"#;

        let parsed = parse_ttml(ttml);
        assert!(!parsed.synced);
        let texts: Vec<&str> = parsed.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(
            texts,
            vec!["白き翼を広げて", "夜空へ舞い上がる", "風を越えて", "永遠の彼方へ"]
        );
    }
}
