//! Every program of sluis holds AWS-LC once. `atoom-key-pair` asks for `aws-lc-sys` beside `aws-lc-rs`, so an update of one of them could
//! bring a second copy: it would still work, because only bytes go from one to the other, but a repair of one copy would not repair the
//! other.

#[test]
fn the_lock_file_has_one_aws_lc() {
    let lock = include_str!("../../../../Cargo.lock");
    for name in ["aws-lc-rs", "aws-lc-sys"] {
        let copies = lock.lines().filter(|l| *l == format!("name = \"{name}\""));
        assert_eq!(copies.count(), 1, "copies of {name} in Cargo.lock");
    }
}
