// Compile this probe from the root of each scanner source tree.
#[path = "src/img.rs"]
mod img;

fn main() {
    for file in std::env::args().skip(1) {
        let bytes = std::fs::read(&file).unwrap();
        println!("{:016x} {}", img::fuzzy_image_hash(&bytes).unwrap(), file);
    }
}
