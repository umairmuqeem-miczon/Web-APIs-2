"""A minimal, strict DER (ASN.1) reader.

Just enough to walk the Android Key Attestation ``KeyDescription`` SEQUENCE and
its context-tagged ``AuthorizationList`` fields, without adding an external
ASN.1 dependency. It is intentionally strict: malformed input raises
``DERError`` rather than guessing, because this parses security-relevant data.
"""


class DERError(ValueError):
    pass


# ASN.1 tag classes
CLASS_UNIVERSAL = 0
CLASS_APPLICATION = 1
CLASS_CONTEXT = 2
CLASS_PRIVATE = 3

# Universal tag numbers we care about
TAG_INTEGER = 2
TAG_ENUMERATED = 10
TAG_OCTET_STRING = 4
TAG_BOOLEAN = 1
TAG_SEQUENCE = 16
TAG_SET = 17


class DERElement:
    __slots__ = ("tag_class", "constructed", "tag_number", "content")

    def __init__(self, tag_class, constructed, tag_number, content):
        self.tag_class = tag_class
        self.constructed = constructed
        self.tag_number = tag_number
        self.content = content  # the value octets (tag/length stripped)

    @property
    def is_sequence(self):
        return self.tag_class == CLASS_UNIVERSAL and self.tag_number == TAG_SEQUENCE

    def children(self):
        """Parse the content as a sequence of DER elements."""
        return read_all(self.content)

    def as_int(self):
        value = 0
        for byte in self.content:
            value = (value << 8) | byte
        return value

    def as_bool(self):
        return any(byte != 0 for byte in self.content)

    def __repr__(self):  # pragma: no cover - debugging aid
        return (
            f"DERElement(class={self.tag_class}, constructed={self.constructed}, "
            f"tag={self.tag_number}, len={len(self.content)})"
        )


def _read_tlv(data, pos):
    if pos >= len(data):
        raise DERError("unexpected end of data while reading tag")

    first = data[pos]
    tag_class = (first & 0xC0) >> 6
    constructed = bool(first & 0x20)
    tag_number = first & 0x1F
    pos += 1

    if tag_number == 0x1F:  # high-tag-number form
        tag_number = 0
        while True:
            if pos >= len(data):
                raise DERError("unexpected end of data while reading high tag")
            byte = data[pos]
            pos += 1
            tag_number = (tag_number << 7) | (byte & 0x7F)
            if not (byte & 0x80):
                break

    if pos >= len(data):
        raise DERError("unexpected end of data while reading length")
    length_byte = data[pos]
    pos += 1

    if length_byte & 0x80:
        num_octets = length_byte & 0x7F
        if num_octets == 0:
            raise DERError("indefinite length is not valid DER")
        if pos + num_octets > len(data):
            raise DERError("length octets overrun data")
        length = 0
        for _ in range(num_octets):
            length = (length << 8) | data[pos]
            pos += 1
    else:
        length = length_byte

    end = pos + length
    if end > len(data):
        raise DERError("content length overruns data")

    element = DERElement(tag_class, constructed, tag_number, data[pos:end])
    return element, end


def read_one(data):
    """Read exactly one top-level element from ``data``."""
    element, _ = _read_tlv(data, 0)
    return element


def read_all(data):
    """Read every top-level element in ``data`` in order."""
    out = []
    pos = 0
    while pos < len(data):
        element, pos = _read_tlv(data, pos)
        out.append(element)
    return out
