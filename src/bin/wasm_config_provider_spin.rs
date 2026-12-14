#[cfg(target_arch = "wasm32")]
mod spin_component {
    use std::io::Write;

    use wasip2::http::types::{
        ErrorCode, Fields, IncomingBody, IncomingRequest, Method, OutgoingBody, OutgoingResponse,
        ResponseOutparam,
    };
    use wasm_config_mgr::provider::http::{
        HttpResponse, MAX_REQUEST_BODY_BYTES, handle_http_request,
    };

    pub struct SpinHttpProvider;

    impl wasip2::exports::http::incoming_handler::Guest for SpinHttpProvider {
        fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
            let response = handle_incoming_request(request);
            send_response(response_out, response);
        }
    }

    fn method_name(method: Method) -> String {
        match method {
            Method::Get => "GET".into(),
            Method::Head => "HEAD".into(),
            Method::Post => "POST".into(),
            Method::Put => "PUT".into(),
            Method::Delete => "DELETE".into(),
            Method::Connect => "CONNECT".into(),
            Method::Options => "OPTIONS".into(),
            Method::Trace => "TRACE".into(),
            Method::Patch => "PATCH".into(),
            Method::Other(value) => value,
        }
    }

    fn read_request_body(request: &IncomingRequest) -> String {
        let Ok(body) = request.consume() else {
            return String::new();
        };
        let Ok(mut stream) = body.stream() else {
            let _ = IncomingBody::finish(body);
            return String::new();
        };

        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        while bytes.len() <= MAX_REQUEST_BODY_BYTES {
            match std::io::Read::read(&mut stream, &mut chunk) {
                Ok(0) => break,
                Ok(n) => bytes.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        drop(stream);
        let _ = IncomingBody::finish(body);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn handle_incoming_request(request: IncomingRequest) -> HttpResponse {
        let method = method_name(request.method());
        let uri = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let headers = request
            .headers()
            .entries()
            .into_iter()
            .filter_map(|(name, value)| String::from_utf8(value).ok().map(|value| (name, value)))
            .collect::<Vec<_>>();
        let body = read_request_body(&request);
        handle_http_request(&method, &uri, &headers, &body)
    }

    fn send_response(response_out: ResponseOutparam, response: HttpResponse) {
        let fields = Fields::new();
        for (name, value) in &response.headers {
            if fields.set(name, &[value.as_bytes().to_vec()]).is_err() {
                ResponseOutparam::set(
                    response_out,
                    Err(ErrorCode::InternalError(Some(
                        "invalid response header".to_string(),
                    ))),
                );
                return;
            }
        }

        let outgoing = OutgoingResponse::new(fields);
        if outgoing.set_status_code(response.status).is_err() {
            ResponseOutparam::set(
                response_out,
                Err(ErrorCode::InternalError(Some(
                    "invalid response status code".to_string(),
                ))),
            );
            return;
        }
        let Ok(body) = outgoing.body() else {
            ResponseOutparam::set(
                response_out,
                Err(ErrorCode::InternalError(Some(
                    "failed to create response body".to_string(),
                ))),
            );
            return;
        };
        ResponseOutparam::set(response_out, Ok(outgoing));

        let Ok(mut stream) = body.write() else {
            let _ = OutgoingBody::finish(body, None);
            return;
        };
        let _ = stream.write_all(response.body.as_bytes());
        let _ = stream.flush();
        drop(stream);
        let _ = OutgoingBody::finish(body, None);
    }
}

#[cfg(target_arch = "wasm32")]
use spin_component::SpinHttpProvider;

#[cfg(target_arch = "wasm32")]
wasip2::http::proxy::export!(SpinHttpProvider);

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::process::ExitCode {
    eprintln!("wasm_config_provider_spin must be built for wasm32-wasip2 and run with Spin");
    std::process::ExitCode::FAILURE
}
