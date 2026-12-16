use crate::model::{AiAction, AiVerdict, CacheItem};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiSettings {
    pub enabled: bool,
    pub base_url: String,
    pub model: String,
    pub timeout_seconds: u64,
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "https://api.openai.com/v1".to_string(),
            model: "gpt-4o-mini".to_string(),
            timeout_seconds: 45,
        }
    }
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    temperature: f32,
    response_format: ResponseFormat,
    messages: [Message<'a>; 2],
}

#[derive(Serialize)]
struct ResponseFormat {
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'a str,
    content: String,
}

#[derive(Deserialize)]
struct ChatResponse {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ResponseMessage,
}

#[derive(Deserialize)]
struct ResponseMessage {
    content: String,
}

#[derive(Deserialize)]
struct ModelOutput {
    decisions: Vec<ModelDecision>,
}

#[derive(Deserialize)]
struct ModelDecision {
    id: String,
    action: AiAction,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    confidence: f32,
}

pub fn analyze(
    settings: &AiSettings,
    api_key: &str,
    items: &[CacheItem],
) -> Result<HashMap<String, AiVerdict>> {
    if api_key.trim().is_empty() {
        bail!("请输入 API Key，或设置 CLEANPILOT_API_KEY 环境变量");
    }
    if items.is_empty() {
        return Ok(HashMap::new());
    }

    let metadata: Vec<serde_json::Value> = items
        .iter()
        .map(|item| {
            let mut extensions: HashMap<String, usize> = HashMap::new();
            for file in &item.files {
                let extension = file
                    .path
                    .extension()
                    .and_then(|value| value.to_str())
                    .unwrap_or("无扩展名")
                    .to_ascii_lowercase();
                *extensions.entry(extension).or_default() += 1;
            }
            let mut extensions: Vec<_> = extensions.into_iter().collect();
            extensions.sort_by_key(|entry| std::cmp::Reverse(entry.1));
            serde_json::json!({
                "id": item.id,
                "category": item.category.label(),
                "local_risk": item.risk.label(),
                "description": item.description,
                "file_count": item.file_count(),
                "bytes": item.total_size,
                "common_extensions": extensions.into_iter().take(8).collect::<Vec<_>>(),
            })
        })
        .collect();

    let system = "你是 Windows 缓存清理安全审查器。只根据缓存类型元数据判断，不得要求文件内容。输出严格 JSON：{\"decisions\":[{\"id\":\"...\",\"action\":\"clean|review|keep\",\"reason\":\"简短中文原因\",\"confidence\":0.0}]}。clean 表示可再生的纯缓存，review 表示不确定，keep 表示可能含用户数据或配置。宁可保留，不得建议删除聊天记录、接收文件、凭据、数据库、设置或更新中文件。没有十足把握时选择 review。";
    let user = format!(
        "请逐项评估以下缓存。本地规则是最高优先级，你只能给出保守建议：\n{}",
        serde_json::to_string_pretty(&metadata)?
    );
    let request = ChatRequest {
        model: &settings.model,
        temperature: 0.0,
        response_format: ResponseFormat {
            kind: "json_object",
        },
        messages: [
            Message {
                role: "system",
                content: system.to_string(),
            },
            Message {
                role: "user",
                content: user,
            },
        ],
    };
    let endpoint = format!(
        "{}/chat/completions",
        settings.base_url.trim_end_matches('/')
    );
    let response = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(settings.timeout_seconds.clamp(10, 120)))
        .build()?
        .post(endpoint)
        .bearer_auth(api_key.trim())
        .json(&request)
        .send()
        .context("无法连接大模型服务")?;
    let status = response.status();
    let body = response.text()?;
    if !status.is_success() {
        let detail = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .pointer("/error/message")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| body.chars().take(300).collect());
        bail!("模型服务返回 {status}：{detail}");
    }
    let response: ChatResponse = serde_json::from_str(&body).context("模型响应格式无效")?;
    let content = response
        .choices
        .first()
        .context("模型没有返回候选结果")?
        .message
        .content
        .trim();
    let json = strip_code_fence(content);
    let output: ModelOutput = serde_json::from_str(json).context("模型没有返回约定的 JSON 决策")?;
    let known_ids: std::collections::HashSet<_> =
        items.iter().map(|item| item.id.as_str()).collect();

    Ok(output
        .decisions
        .into_iter()
        .filter(|decision| known_ids.contains(decision.id.as_str()))
        .map(|decision| {
            (
                decision.id,
                AiVerdict {
                    action: decision.action,
                    reason: if decision.reason.trim().is_empty() {
                        "模型未提供原因".to_string()
                    } else {
                        decision.reason.chars().take(240).collect()
                    },
                    confidence: decision.confidence.clamp(0.0, 1.0),
                },
            )
        })
        .collect())
}

fn strip_code_fence(content: &str) -> &str {
    let content = content.trim();
    if let Some(rest) = content.strip_prefix("```json") {
        return rest.strip_suffix("```").unwrap_or(rest).trim();
    }
    if let Some(rest) = content.strip_prefix("```") {
        return rest.strip_suffix("```").unwrap_or(rest).trim();
    }
    content
}

pub fn apply_verdict(item: &mut CacheItem, verdict: AiVerdict) {
    // 全盘清单的本地规则是「用户逐个确认」。模型说 Clean 也不能把整组文件勾上。
    let allow_clean = item.source != crate::diskfiles::SOURCE
        && item.risk.selectable()
        && verdict.confidence >= 0.70;
    item.selected = match verdict.action {
        AiAction::Clean => allow_clean,
        AiAction::Review | AiAction::Keep => false,
    };
    // AI 改的是 item 级勾选，文件级状态必须同步，否则清理时会出现
    // 「item 取消了但文件仍勾选」或反过来的错位。
    item.sync_file_selection();
    item.ai_verdict = Some(verdict);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Risk};
    use std::path::PathBuf;

    fn item(risk: Risk) -> CacheItem {
        CacheItem {
            id: "test".into(),
            title: "测试缓存".into(),
            source: "测试应用".into(),
            category: Category::Temporary,
            root: PathBuf::new(),
            description: String::new(),
            risk,
            pattern: None,
            files: vec![],
            total_size: 0,
            min_age_hours: 24,
            truncated: false,
            selected: true,
            ai_verdict: None,
        }
    }

    #[test]
    fn model_cannot_elevate_review_risk() {
        let mut value = item(Risk::Review);
        apply_verdict(
            &mut value,
            AiVerdict {
                action: AiAction::Clean,
                reason: "测试".into(),
                confidence: 1.0,
            },
        );
        assert!(!value.selected);
    }

    #[test]
    fn low_confidence_clean_is_not_selected() {
        let mut value = item(Risk::Safe);
        apply_verdict(
            &mut value,
            AiVerdict {
                action: AiAction::Clean,
                reason: "不确定".into(),
                confidence: 0.4,
            },
        );
        assert!(!value.selected);
    }

    #[test]
    fn disk_listing_is_never_selected_by_the_model() {
        let mut value = item(Risk::Manual);
        value.source = crate::diskfiles::SOURCE.to_owned();
        value.files.push(crate::model::FileRecord {
            path: PathBuf::from("src/main.rs"),
            size: 8,
            selected: false,
        });
        apply_verdict(
            &mut value,
            AiVerdict {
                action: AiAction::Clean,
                reason: "看起来像缓存".into(),
                confidence: 1.0,
            },
        );
        assert!(!value.selected, "全盘清单不能被模型勾上");
        assert!(
            value.files.iter().all(|file| !file.selected),
            "模型不能连带勾选全盘清单里的文件"
        );
    }

    #[test]
    fn keep_always_wins() {
        let mut value = item(Risk::Safe);
        apply_verdict(
            &mut value,
            AiVerdict {
                action: AiAction::Keep,
                reason: "保留".into(),
                confidence: 1.0,
            },
        );
        assert!(!value.selected);
    }
}
