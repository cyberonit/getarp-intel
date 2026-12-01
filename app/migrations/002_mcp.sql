-- getarp schema, version 2: the MCP decoy.
-- Applied once by install.sh (as postgres) in its own transaction.

-- What an address has shown it is, besides its class: "mcp" (talked to the MCP
-- decoy), "llm_agent" (acted on a plain-English hint only a language model or a
-- person would read), "token_reuse" (used a secret a decoy handed out).
ALTER TABLE ips ADD COLUMN traits text[] NOT NULL DEFAULT '{}';

-- Every fake secret a decoy handed out, so it is recognised wherever it turns
-- up later: on any sensor, in any decoy, in any kind of request.
CREATE TABLE honeytokens (
    token      text        PRIMARY KEY,
    kind       text        NOT NULL,      -- aws_key, password, api_key, token, cursor
    sensor     text        NOT NULL,      -- where it was handed out
    src_ip     inet,                      -- who received it
    session    text,
    issued_at  timestamptz NOT NULL
);
CREATE INDEX honeytokens_issued_idx ON honeytokens (issued_at DESC);
