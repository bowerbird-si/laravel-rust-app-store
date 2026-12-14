use std::borrow::Cow;

use serde::Deserialize;

#[derive(Deserialize)]
struct NotificationEnvelope<'a> {
    #[serde(rename = "signedPayload", borrow)]
    signed_payload: Cow<'a, str>,
}

pub(crate) fn signed_payload(body: &[u8]) -> Option<Cow<'_, str>> {
    if body.iter().copied().find(|byte| !byte.is_ascii_whitespace()) != Some(b'{') {
        return None;
    }
    let envelope: NotificationEnvelope<'_> = serde_json::from_slice(body).ok()?;
    (!envelope.signed_payload.is_empty()).then_some(envelope.signed_payload)
}
