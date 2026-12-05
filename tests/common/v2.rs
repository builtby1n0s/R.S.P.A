pub fn bytes(name: &str) -> Vec<u8> {
    let hex = include_str!("../../docs/test-vectors-v2.md")
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(field, _)| *field == name)
        .expect("missing v2 fixture")
        .1;
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
