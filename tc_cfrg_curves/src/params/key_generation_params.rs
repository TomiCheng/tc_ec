/// Bouncy Castle's `KeyGenerationParameters` without the random source, which the generator takes
/// at construction. The keys of the CFRG curves have fixed lengths, so it has no fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyGenerationParams;

impl KeyGenerationParams {
    /// The parameters. Constant time.
    pub const fn new() -> Self {
        Self
    }
}
