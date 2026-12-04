# axum-jwt-authorizer

JWT authorizer Layer for Axum.

[![Build status](https://github.com/evilbluebeaver/jwt-authorizer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/evilbluebeaver/jwt-authorizer/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/axum-jwt-authorizer)](https://crates.io/crates/axum-jwt-authorizer)
[![Documentation](https://docs.rs/axum-jwt-authorizer/badge.svg)](https://docs.rs/axum-jwt-authorizer)

## Features

- JWT token verification (Bearer)
    - Algoritms: ECDSA, RSA, EdDSA, HMAC
- JWKS endpoint support
    - Configurable refresh
    - OpenId Connect Discovery
- Validation
    - exp, nbf, iss, aud
- Claims extraction
    - into custom deserializable structs or into `RegisteredClaims` (default)
- Claims checker
- Tracing support (error logging)
- *tonic* support

## Usage

See documentation of the [`axum-jwt-authorizer`](./axum-jwt-authorizer/docs/README.md) module or the [`demo-server`](./demo-server/) example.

## Development

Minimum supported Rust version is 1.75.

## Contributing

Contributions are wellcome!

## License

MIT
