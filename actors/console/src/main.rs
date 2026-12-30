//! `console`: serve | check | version (cli.md).

fn main() {
    sluis_kit::cli::main("console", console::run::Console, console::run::extra)
}
