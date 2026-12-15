use crate::error::CoreError;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_CLEAR: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const LOWER_CLEAR: &str = "abcdefghijkmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const DIGITS_CLEAR: &str = "23456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{}|;:,.<>?";

const WORDLIST: &[&str] = &[
    "anchor",
    "alpine",
    "amber",
    "anvil",
    "apex",
    "arbor",
    "atlas",
    "aurora",
    "badger",
    "bamboo",
    "basalt",
    "beacon",
    "birch",
    "bison",
    "blaze",
    "boulder",
    "breeze",
    "bronze",
    "canyon",
    "carbon",
    "cedar",
    "cipher",
    "citadel",
    "cobalt",
    "comet",
    "compass",
    "copper",
    "coral",
    "crater",
    "crest",
    "crystal",
    "cypress",
    "dagger",
    "delta",
    "desert",
    "dolphin",
    "dragon",
    "drift",
    "dune",
    "dynamo",
    "eagle",
    "echo",
    "eclipse",
    "ember",
    "emerald",
    "enigma",
    "epoch",
    "falcon",
    "fjord",
    "flint",
    "forest",
    "forge",
    "fossil",
    "frost",
    "galaxy",
    "garnet",
    "geyser",
    "glacier",
    "granite",
    "griffin",
    "harbor",
    "harvest",
    "hawk",
    "hazel",
    "helix",
    "horizon",
    "hunter",
    "indigo",
    "island",
    "ivory",
    "jackal",
    "jade",
    "jasper",
    "juniper",
    "kestrel",
    "kinetic",
    "lagoon",
    "lantern",
    "larch",
    "laser",
    "laurel",
    "ledger",
    "leopard",
    "lichen",
    "lotus",
    "lunar",
    "lynx",
    "magnet",
    "mantis",
    "maple",
    "marble",
    "meadow",
    "mercury",
    "meteor",
    "mineral",
    "mirage",
    "monarch",
    "monolith",
    "nebula",
    "nectar",
    "neutron",
    "nexus",
    "nimbus",
    "nomad",
    "north",
    "oak",
    "oasis",
    "obsidian",
    "ocean",
    "olive",
    "omega",
    "onyx",
    "opal",
    "orbit",
    "orchid",
    "orion",
    "osprey",
    "otter",
    "oxide",
    "panther",
    "pebble",
    "pelican",
    "phantom",
    "phoenix",
    "pine",
    "pioneer",
    "planet",
    "plasma",
    "plateau",
    "polar",
    "prism",
    "pulsar",
    "puma",
    "python",
    "quartz",
    "quasar",
    "quiver",
    "radian",
    "rapids",
    "raven",
    "redwood",
    "reef",
    "relic",
    "ridge",
    "river",
    "robin",
    "rocket",
    "ruby",
    "runic",
    "saber",
    "saffron",
    "salmon",
    "sapphire",
    "saturn",
    "scarab",
    "schooner",
    "sequoia",
    "shadow",
    "shield",
    "sierra",
    "signal",
    "silver",
    "slate",
    "solar",
    "solstice",
    "sparrow",
    "spectra",
    "sphinx",
    "spire",
    "spruce",
    "starlight",
    "stealth",
    "stellar",
    "stone",
    "storm",
    "strata",
    "summit",
    "sundial",
    "swift",
    "sylvan",
    "talon",
    "tempest",
    "terra",
    "thistle",
    "thunder",
    "tiger",
    "timber",
    "titan",
    "topaz",
    "torrent",
    "trident",
    "tundra",
    "turbine",
    "twilight",
    "umber",
    "valkyrie",
    "valley",
    "vapor",
    "vector",
    "velvet",
    "vertex",
    "vesper",
    "vanguard",
    "viper",
    "vortex",
    "walrus",
    "warden",
    "willow",
    "winter",
    "wolf",
    "wren",
    "xenon",
    "yarrow",
    "zenith",
    "zephyr",
    "zircon",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: true,
        }
    }
}

pub fn generate_password(opts: &PasswordOptions) -> Result<String, CoreError> {
    if opts.length < 8 || opts.length > 256 {
        return Err(CoreError::InvalidFormat(
            "password length must be between 8 and 256".to_string(),
        ));
    }
    let mut pools: Vec<&[u8]> = Vec::new();
    if opts.uppercase {
        pools.push(if opts.avoid_ambiguous {
            UPPER_CLEAR.as_bytes()
        } else {
            UPPER.as_bytes()
        });
    }
    if opts.lowercase {
        pools.push(if opts.avoid_ambiguous {
            LOWER_CLEAR.as_bytes()
        } else {
            LOWER.as_bytes()
        });
    }
    if opts.digits {
        pools.push(if opts.avoid_ambiguous {
            DIGITS_CLEAR.as_bytes()
        } else {
            DIGITS.as_bytes()
        });
    }
    if opts.symbols {
        pools.push(SYMBOLS.as_bytes());
    }
    if pools.is_empty() {
        return Err(CoreError::InvalidFormat(
            "at least one character class must be enabled".to_string(),
        ));
    }

    let mut combined = Vec::new();
    for pool in &pools {
        combined.extend_from_slice(pool);
    }

    let mut rng = rand::thread_rng();
    let mut chars: Vec<char> = Vec::with_capacity(opts.length);
    for pool in &pools {
        let idx = rng.gen_range(0..pool.len());
        chars.push(char::from(pool[idx]));
    }
    while chars.len() < opts.length {
        let idx = rng.gen_range(0..combined.len());
        chars.push(char::from(combined[idx]));
    }
    chars.shuffle(&mut rng);
    Ok(chars.into_iter().collect())
}

pub fn generate_passphrase(words: usize, separator: &str) -> Result<String, CoreError> {
    if !(4..=16).contains(&words) {
        return Err(CoreError::InvalidFormat(
            "passphrase word count must be between 4 and 16".to_string(),
        ));
    }
    let mut rng = rand::thread_rng();
    let mut picked = Vec::with_capacity(words);
    for _ in 0..words {
        let idx = rng.gen_range(0..WORDLIST.len());
        picked.push(WORDLIST[idx]);
    }
    Ok(picked.join(separator))
}
