//! `kv`: serve | check | version (cli.md).

fn main() {
    sluis_kit::cli::main("kv", kv::run::Kv, kv::run::extra)
}
