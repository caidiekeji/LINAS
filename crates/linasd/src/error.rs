use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Clone, Debug, Serialize)]
pub struct FieldError {
    pub field: String,
    pub reason: String,
}

impl FieldError {
    pub fn new(field: &str, reason: impl Into<String>) -> Self {
        Self {
            field: field.to_string(),
            reason: reason.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub title: String,
    pub detail: String,
    pub field_errors: Vec<FieldError>,
    pub retryable: bool,
    pub trace_id: String,
    pub extra: Map<String, Value>,
}

#[derive(Serialize)]
struct ProblemBody {
    #[serde(rename = "type")]
    kind: String,
    title: String,
    status: u16,
    code: String,
    detail: String,
    field_errors: Vec<FieldError>,
    trace_id: String,
    retryable: bool,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl ApiError {
    pub fn new(
        trace_id: &str,
        status: StatusCode,
        code: &str,
        title: &str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: code.to_string(),
            title: title.to_string(),
            detail: detail.into(),
            field_errors: Vec::new(),
            retryable: false,
            trace_id: trace_id.to_string(),
            extra: Map::new(),
        }
    }

    pub fn validation(
        trace_id: &str,
        detail: impl Into<String>,
        field_errors: Vec<FieldError>,
    ) -> Self {
        Self::new(
            trace_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            "LINAS-VALID-001",
            "字段校验失败",
            detail,
        )
        .with_field_errors(field_errors)
    }

    pub fn field(trace_id: &str, field: &str, reason: impl Into<String>) -> Self {
        Self::validation(
            trace_id,
            "请求字段不符合约束",
            vec![FieldError::new(field, reason)],
        )
    }

    pub fn bad_request(trace_id: &str, detail: impl Into<String>) -> Self {
        Self::new(
            trace_id,
            StatusCode::BAD_REQUEST,
            "LINAS-VALID-001",
            "请求格式错误",
            detail,
        )
    }

    pub fn unauthorized(trace_id: &str, detail: impl Into<String>) -> Self {
        let mut error = Self::new(
            trace_id,
            StatusCode::UNAUTHORIZED,
            "LINAS-AUTH-001",
            "认证失败",
            detail,
        );
        error.retryable = true;
        error
    }

    pub fn auth_error(trace_id: &str, code: &str, detail: impl Into<String>) -> Self {
        Self::new(trace_id, StatusCode::UNAUTHORIZED, code, "认证失败", detail)
    }

    pub fn forbidden(trace_id: &str, code: &str, detail: impl Into<String>) -> Self {
        Self::new(trace_id, StatusCode::FORBIDDEN, code, "无权限", detail)
    }

    pub fn not_found(trace_id: &str) -> Self {
        Self::new(
            trace_id,
            StatusCode::NOT_FOUND,
            "LINAS-NOT-FOUND",
            "目标不存在",
            "请求的资源不存在或无权限查看",
        )
    }

    pub fn conflict(trace_id: &str, detail: impl Into<String>) -> Self {
        Self::new(
            trace_id,
            StatusCode::CONFLICT,
            "LINAS-CONFLICT",
            "资源冲突",
            detail,
        )
    }

    pub fn internal(trace_id: &str) -> Self {
        Self::new(
            trace_id,
            StatusCode::INTERNAL_SERVER_ERROR,
            "LINAS-INTERNAL-001",
            "内部错误",
            "服务暂时不可用，请稍后重试",
        )
    }

    pub fn with_field_errors(mut self, errors: Vec<FieldError>) -> Self {
        self.field_errors = errors;
        self
    }

    pub fn with_extra(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.extra.insert(key.to_string(), value.into());
        self
    }

    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status;
        let body = ProblemBody {
            kind: format!("https://linas.local/problems/{}", self.code),
            title: self.title,
            status: status.as_u16(),
            code: self.code,
            detail: self.detail,
            field_errors: self.field_errors,
            trace_id: self.trace_id,
            retryable: self.retryable,
            extra: self.extra,
        };
        let mut response = (status, Json(body)).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json; charset=utf-8"),
        );
        if status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"linas\""),
            );
        }
        response
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
