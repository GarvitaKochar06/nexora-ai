# Map of common Cyrillic, Greek, and other script characters that resemble Latin characters
HOMOGLYPH_MAP = {
    # Cyrillic homoglyphs
    'а': 'a', 'б': 'b', 'в': 'v', 'г': 'g', 'д': 'd', 'е': 'e', 'ж': 'zh', 'з': 'z',
    'и': 'i', 'й': 'y', 'к': 'k', 'л': 'l', 'м': 'm', 'н': 'h', 'о': 'o', 'п': 'p',
    'р': 'p', 'с': 'c', 'т': 't', 'у': 'y', 'ф': 'f', 'х': 'x', 'ц': 'ts', 'ч': 'ch',
    'ш': 'sh', 'щ': 'shch', 'ъ': '', 'ы': 'y', 'ь': '', 'э': 'e', 'ю': 'yu', 'я': 'ya',
    'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԝ': 'w',
    # Greek homoglyphs
    'α': 'a', 'β': 'b', 'γ': 'g', 'δ': 'd', 'ε': 'e', 'ζ': 'z', 'η': 'h', 'θ': 'th',
    'ι': 'i', 'κ': 'k', 'λ': 'l', 'μ': 'm', 'ν': 'n', 'ξ': 'x', 'ο': 'o', 'π': 'p',
    'ρ': 'p', 'σ': 's', 'τ': 't', 'υ': 'y', 'φ': 'ph', 'χ': 'x', 'ψ': 'ps', 'ω': 'o',
    # Mathematical and other symbols resembling Latin
    '𝗀': 'g', '𝖻': 'b', '𝖼': 'c', '𝖾': 'e', '𝗁': 'h', '𝗂': 'i', '𝗃': 'j', '𝗄': 'k',
    '𝗅': 'l', '𝗈': 'o', '𝗉': 'p', '𝗊': 'q', '𝗋': 'r', '𝗌': 's', '𝗍': 't', '𝗎': 'u',
    '𝗏': 'v', '𝗐': 'w', '𝗑': 'x', '𝗒': 'y', '𝗓': 'z'
}


def is_homograph_candidate(domain: str) -> bool:
    """Checks if the domain is Punycode or contains characters from non-Latin scripts."""
    # Check if raw string is punycode format
    if domain.lower().startswith("xn--"):
        return True
    
    # Check if characters are outside standard ASCII / Latin block and exist in map
    for char in domain:
        if ord(char) > 127 and char in HOMOGLYPH_MAP:
            return True
            
    return False


def get_homoglyph_translation(domain: str) -> str:
    """Translates homoglyphs in a domain string into their Latin equivalents.
    
    This exposes what the domain is attempting to visually spoof.
    """
    # If the domain starts with xn--, decode it first
    decoded_domain = domain
    if domain.lower().startswith("xn--"):
        try:
            decoded_domain = domain.encode('ascii').decode('idna')
        except Exception:
            # Fallback to original string if IDNA decoding fails
            decoded_domain = domain

    translated = []
    for char in decoded_domain:
        translated.append(HOMOGLYPH_MAP.get(char, char))
        
    return "".join(translated)
