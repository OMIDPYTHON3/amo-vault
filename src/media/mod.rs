//! Media metadata normalization, browser compatibility detection, and subtitle
//! conversion helpers (no plaintext files are ever created).

pub mod ffmpeg;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StreamInfo {
    /// Absolute stream index in the container (safe to use with ffmpeg -map 0:<index>).
    pub index: u32,
    pub codec: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub channels: Option<u32>,
    pub sample_rate: Option<u32>,
    pub bit_rate: Option<u64>,
    pub language: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProbeData {
    pub container: Option<String>,
    pub duration_ms: Option<i64>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub bit_rate: Option<i64>,
    pub video_codec: Option<String>,
    pub audio_codec: Option<String>,
    pub video_streams: Vec<StreamInfo>,
    pub audio_streams: Vec<StreamInfo>,
    pub subtitle_streams: Vec<StreamInfo>,
    pub browser_compatible: bool,
    pub compatibility_reason: Option<String>,
}

fn parse_u64_str(v: Option<&Value>) -> Option<u64> {
    match v {
        Some(Value::String(s)) => s.parse::<u64>().ok(),
        Some(Value::Number(n)) => n.as_u64(),
        _ => None,
    }
}

fn parse_f64_str(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::String(s)) => s.parse::<f64>().ok(),
        Some(Value::Number(n)) => n.as_f64(),
        _ => None,
    }
}

fn clean_identifier(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty()
        || s.len() > 32
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

const TEXT_SUBTITLE_CODECS: [&str; 7] =
    ["subrip", "srt", "ass", "ssa", "webvtt", "mov_text", "text"];

/// Parse FFprobe JSON into strictly technical metadata. Container tags, titles,
/// filenames, and other identifying metadata are intentionally discarded.
pub fn parse_ffprobe_json(
    input: &[u8],
    mime_type: &str,
    media_kind: &str,
) -> Result<ProbeData, String> {
    let root: Value =
        serde_json::from_slice(input).map_err(|e| format!("invalid ffprobe json: {e}"))?;
    let format = root.get("format");
    let container = format
        .and_then(|f| f.get("format_name"))
        .and_then(|v| v.as_str())
        .map(|s| {
            s.split(',')
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(32)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());
    let duration_secs = format
        .and_then(|f| parse_f64_str(f.get("duration")))
        .filter(|d| d.is_finite() && *d >= 0.0);
    let bit_rate = format
        .and_then(|f| parse_u64_str(f.get("bit_rate")))
        .map(|v| v.min(i64::MAX as u64) as i64);

    let mut video_streams = Vec::new();
    let mut audio_streams = Vec::new();
    let mut subtitle_streams = Vec::new();
    let mut max_stream_duration_ms: Option<i64> = None;

    if let Some(streams) = root.get("streams").and_then(|v| v.as_array()) {
        for stream in streams {
            let codec_type = stream
                .get("codec_type")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let index = stream.get("index").and_then(|v| v.as_u64()).unwrap_or(0);
            if index > u32::MAX as u64 {
                continue;
            }
            let codec = stream
                .get("codec_name")
                .and_then(|v| v.as_str())
                .and_then(clean_identifier);
            let language = stream
                .get("tags")
                .and_then(|t| t.get("language"))
                .and_then(|v| v.as_str())
                .and_then(clean_identifier);
            let duration_ms = parse_f64_str(stream.get("duration"))
                .filter(|d| d.is_finite() && *d >= 0.0)
                .map(|d| (d * 1000.0).round() as i64);
            if let Some(d) = duration_ms {
                max_stream_duration_ms =
                    Some(max_stream_duration_ms.map(|m| m.max(d)).unwrap_or(d));
            }
            match codec_type {
                "video" => {
                    let attached_pic = stream
                        .get("disposition")
                        .and_then(|d| d.get("attached_pic"))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0)
                        != 0;
                    if attached_pic {
                        continue;
                    }
                    video_streams.push(StreamInfo {
                        index: index as u32,
                        codec: codec.clone(),
                        width: stream
                            .get("width")
                            .and_then(|v| v.as_u64())
                            .and_then(|v| u32::try_from(v).ok()),
                        height: stream
                            .get("height")
                            .and_then(|v| v.as_u64())
                            .and_then(|v| u32::try_from(v).ok()),
                        channels: None,
                        sample_rate: None,
                        bit_rate: parse_u64_str(stream.get("bit_rate")),
                        language,
                    });
                }
                "audio" => {
                    audio_streams.push(StreamInfo {
                        index: index as u32,
                        codec: codec.clone(),
                        width: None,
                        height: None,
                        channels: stream
                            .get("channels")
                            .and_then(|v| v.as_u64())
                            .and_then(|v| u32::try_from(v).ok()),
                        sample_rate: parse_u64_str(stream.get("sample_rate"))
                            .and_then(|v| u32::try_from(v).ok()),
                        bit_rate: parse_u64_str(stream.get("bit_rate")),
                        language,
                    });
                }
                "subtitle" => {
                    if let Some(codec) =
                        codec.filter(|c| TEXT_SUBTITLE_CODECS.contains(&c.as_str()))
                    {
                        subtitle_streams.push(StreamInfo {
                            index: index as u32,
                            codec: Some(codec),
                            width: None,
                            height: None,
                            channels: None,
                            sample_rate: None,
                            bit_rate: None,
                            language,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    let duration_ms = duration_secs
        .map(|d| (d * 1000.0).round() as i64)
        .or(max_stream_duration_ms);
    let primary_video = video_streams.first();
    let primary_audio = audio_streams.first();
    let video_codec = primary_video.and_then(|s| s.codec.clone());
    let audio_codec = primary_audio.and_then(|s| s.codec.clone());
    let width = primary_video.and_then(|s| s.width).map(|v| v as i64);
    let height = primary_video.and_then(|s| s.height).map(|v| v as i64);
    let (browser_compatible, compatibility_reason) = detect_browser_compatibility(
        media_kind,
        mime_type,
        container.as_deref(),
        video_codec.as_deref(),
        audio_codec.as_deref(),
    );

    Ok(ProbeData {
        container,
        duration_ms,
        width,
        height,
        bit_rate,
        video_codec,
        audio_codec,
        video_streams,
        audio_streams,
        subtitle_streams,
        browser_compatible,
        compatibility_reason,
    })
}

/// Conservative browser compatibility check. Direct streaming works for MP4/MOV
/// with H.264 + AAC/MP3 (or no audio) and WebM with VP8/VP9/AV1 + Opus/Vorbis;
/// other combinations can be transcoded on demand when enabled.
pub fn detect_browser_compatibility(
    media_kind: &str,
    mime_type: &str,
    container: Option<&str>,
    video_codec: Option<&str>,
    audio_codec: Option<&str>,
) -> (bool, Option<String>) {
    if media_kind == "image" {
        return (true, None);
    }
    if media_kind == "audio" {
        let ok = matches!(
            mime_type,
            "audio/mpeg"
                | "audio/mp4"
                | "audio/aac"
                | "audio/ogg"
                | "audio/opus"
                | "audio/wav"
                | "audio/x-wav"
                | "audio/flac"
                | "audio/webm"
                | "audio/m4a"
        );
        if ok {
            return (true, None);
        }
        return (
            false,
            Some("This audio format may not play directly in all browsers.".into()),
        );
    }
    if media_kind != "video" {
        return (true, None);
    }
    let container_str = container.unwrap_or("").to_ascii_lowercase();
    let mime_str = mime_type.to_ascii_lowercase();
    let is_mp4_family = mime_str == "video/mp4"
        || mime_str == "video/quicktime"
        || mime_str == "video/x-m4v"
        || container_str.contains("mp4")
        || container_str.contains("mov");
    // Matroska containers are WebM-compatible only when the codecs inside are
    // WebM codecs; the codec checks below decide that, so treat both as a WebM
    // container family.
    let webm_ok = mime_str == "video/webm"
        || container_str.contains("webm")
        || container_str.contains("matroska");
    let video_ok = match video_codec {
        Some("h264") => is_mp4_family,
        Some("vp8") | Some("vp9") | Some("av1") => webm_ok || is_mp4_family,
        Some("hevc") | Some("h265") | Some("mpeg2video") | Some("mpeg4") | Some("vc1")
        | Some("wmv3") => false,
        Some(_) => false,
        None => true,
    };
    let audio_ok = match audio_codec {
        None => true,
        Some("aac") | Some("mp3") => is_mp4_family,
        Some("opus") | Some("vorbis") => webm_ok,
        Some("flac") => is_mp4_family || webm_ok,
        Some(_) => false,
    };
    if video_ok && audio_ok {
        (true, None)
    } else {
        let reason = match (video_codec, audio_codec) {
            (Some(v), _) if !video_ok => {
                format!("Video codec '{v}' may not play in this browser without transcoding.")
            }
            (_, Some(a)) if !audio_ok => {
                format!("Audio codec '{a}' may not play in this browser without transcoding.")
            }
            _ => {
                "This container/codec combination may not play in this browser without transcoding."
                    .to_string()
            }
        };
        (false, Some(reason))
    }
}

/// Convert SRT text to WebVTT. If the input already starts with `WEBVTT`, it is
/// returned as valid WebVTT. Rejects non-UTF-8 and unreasonable sizes.
pub fn srt_to_vtt(input: &[u8]) -> Result<String, String> {
    if input.len() > 16 * 1024 * 1024 {
        return Err("subtitle file is too large".into());
    }
    let text =
        std::str::from_utf8(input).map_err(|_| "subtitle file is not valid UTF-8".to_string())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    if normalized.trim_start().starts_with("WEBVTT") {
        return Ok(normalized);
    }
    let mut out = String::with_capacity(normalized.len() + 16);
    out.push_str("WEBVTT\n\n");
    let mut first_block = true;
    for block in normalized.split("\n\n") {
        let trimmed = block.trim_matches('\n');
        if trimmed.trim().is_empty() {
            continue;
        }
        let lines: Vec<&str> = trimmed.lines().collect();
        // Drop a leading numeric SRT sequence counter if the next line is a cue
        // timing line; WebVTT doesn't require identifiers.
        let start_idx = if lines.len() >= 2
            && lines[0].trim().chars().all(|c| c.is_ascii_digit())
            && lines[1].contains("-->")
        {
            1
        } else {
            0
        };
        if !first_block {
            out.push('\n');
        }
        first_block = false;
        for (i, line) in lines[start_idx..].iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            if line.contains("-->") {
                // Replace comma decimal separators in timestamps with dots.
                out.push_str(&line.replace(',', "."));
            } else {
                out.push_str(line);
            }
        }
        out.push('\n');
    }
    if !out.ends_with("\n\n") {
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srt_conversion_works() {
        let srt = b"1\r\n00:00:01,000 --> 00:00:03,500\r\nHello\r\nworld\r\n\r\n2\r\n00:00:04,000 --> 00:00:05,000\r\nSecond cue\r\n";
        let vtt = srt_to_vtt(srt).unwrap();
        assert!(vtt.starts_with("WEBVTT\n\n00:00:01.000 --> 00:00:03.500\nHello\nworld\n"));
        assert!(vtt.contains("00:00:04.000 --> 00:00:05.000\nSecond cue"));
        assert!(!vtt.contains("\r"));
        // Already-VTT input passes through.
        let vtt2 = srt_to_vtt(vtt.as_bytes()).unwrap();
        assert!(vtt2.starts_with("WEBVTT"));
    }

    #[test]
    fn srt_rejects_invalid() {
        assert!(srt_to_vtt(&[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn compatibility_cases() {
        assert!(
            detect_browser_compatibility(
                "video",
                "video/mp4",
                Some("mp4"),
                Some("h264"),
                Some("aac")
            )
            .0
        );
        assert!(
            !detect_browser_compatibility(
                "video",
                "video/mp4",
                Some("mp4"),
                Some("hevc"),
                Some("aac")
            )
            .0
        );
        assert!(
            !detect_browser_compatibility(
                "video",
                "video/x-matroska",
                Some("matroska"),
                Some("h264"),
                Some("aac")
            )
            .0
        );
        assert!(
            detect_browser_compatibility(
                "video",
                "video/webm",
                Some("webm"),
                Some("vp9"),
                Some("opus")
            )
            .0
        );
        assert!(
            detect_browser_compatibility("audio", "audio/mpeg", Some("mp3"), None, Some("mp3")).0
        );
        assert!(detect_browser_compatibility("image", "image/jpeg", None, None, None).0);
    }

    #[test]
    fn probe_parser_extracts_only_technical_fields() {
        let json = br#"{
          "format": {"format_name": "mov,mp4,m4a,3gp,3g2,mj2", "duration": "12.500", "bit_rate": "800000",
                     "tags": {"title": "Secret Movie Title", "filename": "secret.mp4"}},
          "streams": [
            {"index": 0, "codec_type": "video", "codec_name": "h264", "width": 1920, "height": 1080,
             "duration": "12.5", "tags": {"title": "Secret Stream"}},
            {"index": 1, "codec_type": "audio", "codec_name": "aac", "channels": 2, "sample_rate": "48000",
             "tags": {"language": "eng", "title": "Secret audio"}},
            {"index": 2, "codec_type": "subtitle", "codec_name": "subrip", "tags": {"language": "eng"}},
            {"index": 3, "codec_type": "subtitle", "codec_name": "hdmv_pgs_subtitle"}
          ]
        }"#;
        let probe = parse_ffprobe_json(json, "video/mp4", "video").unwrap();
        assert_eq!(probe.container.as_deref(), Some("mov"));
        assert_eq!(probe.duration_ms, Some(12_500));
        assert_eq!(probe.width, Some(1920));
        assert_eq!(probe.height, Some(1080));
        assert_eq!(probe.video_codec.as_deref(), Some("h264"));
        assert_eq!(probe.audio_codec.as_deref(), Some("aac"));
        assert_eq!(probe.video_streams.len(), 1);
        assert_eq!(probe.audio_streams.len(), 1);
        assert_eq!(probe.subtitle_streams.len(), 1);
        assert_eq!(probe.subtitle_streams[0].index, 2);
        assert!(probe.browser_compatible);
        let serialized = serde_json::to_string(&probe.video_streams).unwrap();
        assert!(!serialized.contains("Secret"));
    }
}
