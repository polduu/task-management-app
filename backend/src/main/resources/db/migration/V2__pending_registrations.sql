CREATE TABLE pending_registrations (
    id            uuid                        NOT NULL,
    email         varchar(255)                NOT NULL,
    full_name     varchar(100)                NOT NULL,
    password_hash varchar(60)                 NOT NULL,
    username      varchar(50)                 NOT NULL,
    token_hash    varchar(64)                 NOT NULL,
    created_at    timestamp(6) with time zone NOT NULL,
    expires_at    timestamp(6) with time zone NOT NULL,
    CONSTRAINT pending_registrations_token_hash_unique UNIQUE (token_hash),
    CONSTRAINT pending_registrations_pkey PRIMARY KEY (id));

CREATE INDEX idx_pending_registrations_email ON pending_registrations (email)
    
