"""Table tenue à la main : ce qu'une faiblesse CWE permet de faire, en mots simples."""

COMMANDS = "Run their own commands"
NO_PASSWORD = "Get in without a password"
MEMORY = "Break the memory"
RIGHTS = "Do what they are not allowed to"
FILES = "Read or change files"
TRICK = "Trick the server or visitor"
OTHER = "Other"

_BY_EFFECT = {
    COMMANDS: (74, 77, 78, 88, 89, 90, 91, 94, 95, 96, 98, 502, 917, 1321, 1336),
    NO_PASSWORD: (259, 287, 288, 289, 290, 294, 295, 302, 303, 304, 305, 306, 307, 345, 347, 384, 521, 613, 620, 640,
                  798, 1188, 1391, 1392, 1393),
    MEMORY: (119, 120, 121, 122, 124, 125, 126, 127, 129, 131, 134, 190, 191, 415, 416, 457, 476, 665, 680, 787, 805,
             822, 823, 824, 843),
    RIGHTS: (250, 266, 267, 269, 270, 271, 276, 281, 284, 285, 425, 566, 639, 732, 749, 862, 863, 915, 1220),
    FILES: (22, 23, 35, 36, 59, 73, 200, 201, 209, 312, 319, 377, 379, 434, 522, 532, 538, 548, 552, 611),
    TRICK: (79, 80, 93, 113, 346, 352, 441, 444, 601, 918, 942, 1021),
}  # fmt: skip
_EFFECTS = {f"CWE-{number}": effect for effect, numbers in _BY_EFFECT.items() for number in numbers}


def effect_of(cwe_ids: list[str] | None) -> str | None:
    """Un seul effet par CVE : la première faiblesse connue de la table. None sans aucun code CWE."""
    codes = [c for c in cwe_ids or [] if c and c.startswith("CWE-")]
    if not codes:
        return None
    return next((_EFFECTS[c] for c in codes if c in _EFFECTS), OTHER)
