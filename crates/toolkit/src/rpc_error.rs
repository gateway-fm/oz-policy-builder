use ozpb_api_types::ToolError;

/// How a shell reports errors from an RPC source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcErrorText {
    /// A stdio server: one user, reading an endpoint they named, in their own trust domain, as
    /// the CLI does. The endpoint's words are theirs, and the useful part of the error, quoted
    /// bounded where the source library reads them ([`ozpb_source_rpc::quoted_text`]); any
    /// control character left in the message is escaped here, so no reply can drive a terminal.
    Verbatim,
    /// A hosted server: the endpoint is the operator's, and its words reach whoever holds the
    /// token. A transport error quotes the URL, path included, where providers put API keys; a
    /// JSON-RPC error carries the endpoint's message and data; a reply can reflect the request
    /// or name anything as its network. Only the category reaches the client, as the authority
    /// scan (`scan_tool_error`) and target capture already report it.
    Withheld,
}

/// The stable code of a failed RPC read.
pub fn rpc_error_code(error: &ozpb_source_rpc::RpcError) -> ozpb_api_types::ErrorCode {
    use ozpb_api_types::ErrorCode as EC;
    use ozpb_source_rpc::RpcError as E;
    match error {
        E::NotFound(_) => EC::ETxNotFound,
        E::NetworkMismatch { .. } => EC::ENetworkMismatch,
        E::EnvelopeTooLarge(_) => EC::EResourceLimit,
        E::EnvelopeParse(_) => EC::EEnvelopeParse,
        E::UnsupportedEnvelope(_) => EC::EUnsupportedEnvelope,
        _ => EC::ERpc,
    }
}

/// A failed RPC read as a tool error, worded as `text` says. Withheld, an error keeps its code
/// and its words only where nothing in them came from the endpoint: the caller's own envelope
/// refused before any request, the caller's transaction hash, and the protocol numbers.
pub fn rpc_tool_err(error: ozpb_source_rpc::RpcError, text: RpcErrorText) -> ToolError {
    use ozpb_source_rpc::RpcError as E;
    let code = rpc_error_code(&error);
    let message = match (text, &error) {
        (RpcErrorText::Verbatim, _) => escape_controls(&error.to_string()),
        (
            RpcErrorText::Withheld,
            E::EnvelopeTooLarge(_)
            | E::EnvelopeParse(_)
            | E::UnsupportedEnvelope(_)
            | E::NotFound(_)
            | E::UnsupportedProtocol { .. },
        ) => error.to_string(),
        (RpcErrorText::Withheld, E::NetworkMismatch { .. }) => {
            "E_NETWORK_MISMATCH: the RPC endpoint reports a different network than the one \
             requested (endpoint detail withheld)"
                .to_string()
        }
        (RpcErrorText::Withheld, E::Transport(_)) => {
            "E_RPC: the RPC endpoint could not be reached (endpoint detail withheld)".to_string()
        }
        (RpcErrorText::Withheld, _) => {
            "E_RPC: the RPC endpoint did not give a usable answer (endpoint detail withheld)"
                .to_string()
        }
    };
    ToolError::new(code, message)
}

/// `text` with every control character written as its escape.
fn escape_controls(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    escaped
}
