"""Cryptographically secure password and passphrase generation."""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass

WORDLIST = (
    "anchor", "apple", "arrow", "atlas", "autumn", "badger", "bamboo", "beacon",
    "birch", "bison", "blaze", "bloom", "boulder", "breeze", "bronze", "cactus",
    "canyon", "carbon", "cedar", "cipher", "cliff", "cloud", "cobalt", "comet",
    "coral", "cosmos", "crane", "crystal", "dagger", "dawn", "delta", "desert",
    "diamond", "dolphin", "dragon", "drift", "eagle", "ember", "falcon", "fern",
    "flame", "flint", "forest", "fossil", "fox", "frost", "galaxy", "garden",
    "garnet", "gecko", "glacier", "granite", "harbor", "hawk", "hazel", "heron",
    "hollow", "horizon", "ibis", "indigo", "iris", "iron", "island", "ivory",
    "jade", "jasper", "jungle", "juniper", "kelp", "kestrel", "lagoon", "lantern",
    "lark", "lava", "leaf", "lemur", "lily", "linen", "lotus", "lunar",
    "lynx", "magnet", "maple", "marble", "meadow", "mesa", "meteor", "mint",
    "mist", "moon", "moss", "nectar", "nebula", "nickel", "north", "oak",
    "oasis", "obsidian", "ocean", "olive", "onyx", "opal", "orbit", "orchid",
    "otter", "owl", "palm", "panther", "pearl", "pebble", "pepper", "petal",
    "pine", "planet", "plume", "polar", "prairie", "quartz", "quill", "raven",
    "reef", "ridge", "river", "robin", "rocket", "rose", "saffron", "sage",
    "salmon", "sapphire", "scarlet", "sequoia", "shadow", "shell", "silver", "sky",
    "slate", "snow", "solar", "sparrow", "spice", "spring", "spruce", "stone",
    "storm", "summit", "sunset", "swift", "sycamore", "talon", "tango", "teal",
    "thistle", "thunder", "tiger", "timber", "topaz", "torch", "tulip", "tundra",
    "turtle", "twilight", "umber", "valley", "velvet", "violet", "viper", "walnut",
    "wave", "willow", "winter", "wolf", "wren", "yarrow", "zephyr", "zinc",
    "amber", "basalt", "cobble", "dune", "echo", "fjord", "grove", "haven",
    "ink", "jet", "kite", "lumen", "marsh", "nova", "orbit", "plume",
    "quest", "rune", "sierra", "tide", "unity", "vale", "whisper", "xenon",
    "yonder", "zenith", "acorn", "brook", "cinder", "drift", "elm", "flare",
    "gale", "hollow", "isle", "juno", "koda", "lark", "mira", "noble",
    "opal", "pico", "quasar", "rio", "sol", "terra", "ultra", "vesper",
    "west", "xylem", "yukon", "zale", "aero", "bluff", "cove", "dell",
    "ember", "fen", "glen", "holt", "ion", "jett", "knoll", "loch",
    "moor", "nook", "orin", "ply", "quirk", "rell", "sable", "tarn",
    "urn", "vorn", "wold", "xeric", "yare", "zorn", "arbor", "briar",
    "cairn", "dusk", "eira", "firth", "garnet", "heath", "ivor", "jasp",
    "keld", "lir", "mire", "nere", "oriel", "penn", "quire", "rill",
    "sorn", "tor", "umber", "vail", "wynd", "xyst", "yill", "zeph",
)

AMBIGUOUS = set("Il1O0o|`'\"")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?"


@dataclass(slots=True)
class GeneratedSecret:
    value: str
    mode: str
    entropy_bits: float

    def to_dict(self) -> dict[str, object]:
        return {"value": self.value, "mode": self.mode, "entropy_bits": round(self.entropy_bits, 2)}


def generate_passphrase(
    words: int = 6,
    separator: str = "-",
    *,
    capitalize: bool = False,
    add_number: bool = False,
    add_symbol: bool = False,
) -> GeneratedSecret:
    if words < 3:
        raise ValueError("Passphrases require at least 3 words")
    if words > 20:
        raise ValueError("Passphrases are limited to 20 words")
    unique_words = list(dict.fromkeys(WORDLIST))
    chosen = [secrets.choice(unique_words) for _ in range(words)]
    if capitalize:
        chosen = [word.capitalize() for word in chosen]
    value = separator.join(chosen)
    entropy = words * math.log2(len(unique_words))
    if add_number:
        value += separator + f"{secrets.randbelow(100):02d}"
        entropy += math.log2(100)
    if add_symbol:
        value += secrets.choice(SYMBOLS)
        entropy += math.log2(len(SYMBOLS))
    return GeneratedSecret(value, "passphrase", entropy)


def generate_password(
    length: int = 20,
    *,
    use_lower: bool = True,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    avoid_ambiguous: bool = False,
) -> GeneratedSecret:
    if length < 8:
        raise ValueError("Generated passwords require at least 8 characters")
    if length > 256:
        raise ValueError("Generated passwords are limited to 256 characters")
    pools: list[str] = []
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(SYMBOLS)
    if not pools:
        raise ValueError("At least one character class must be enabled")
    if avoid_ambiguous:
        pools = ["".join(char for char in pool if char not in AMBIGUOUS) for pool in pools]
        pools = [pool for pool in pools if pool]
    if length < len(pools):
        raise ValueError("Length is too short for the selected character classes")

    characters = [secrets.choice(pool) for pool in pools]
    combined = "".join(pools)
    characters.extend(secrets.choice(combined) for _ in range(length - len(characters)))
    secrets.SystemRandom().shuffle(characters)
    entropy = length * math.log2(len(combined))
    return GeneratedSecret("".join(characters), "password", entropy)
