"""PAdES: detached CAdES signature inside a PDF and extraction of the signatures of a PDF.

The signature is added as an *incremental update*: the bytes of the original PDF are not
touched (so earlier signatures still verify) and appended at the end are the
signature, an invisible signature field, the modified pages/catalog and a new
cross-reference table. The signature covers the whole file except the value of
``/Contents`` (``/ByteRange``).

``pypdf`` is only used to *read* the PDF structure; signing, timestamping and
verification are our own code (no PDF signing
libraries).
"""

import io
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from asn1crypto import cms
from pypdf import PdfReader
from pypdf.errors import PyPdfError
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    NumberObject,
    PdfObject,
)

from notary.i18n import t

# Bytes reserved for the CMS signature (with timestamp and certificate they usually take 5-9 KB).
SIGNATURE_RESERVE = 20000

_BYTE_RANGE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")
_SUB_FILTER = re.compile(rb"/SubFilter\s*/([^\s/<>\[\]()]+)")
_STARTXREF = re.compile(rb"startxref\s+(\d+)")


@dataclass
class PdfSignature:
    """A signature found in a PDF, with the bytes it covers."""

    sub_filter: str
    cms: bytes
    signed_content: bytes
    range_end: int


def _serialize(obj: PdfObject) -> bytes:
    buffer = io.BytesIO()
    obj.write_to_stream(buffer)
    return buffer.getvalue()


def _copy_dict(source: DictionaryObject) -> DictionaryObject:
    """Copies a dictionary keeping indirect references unresolved."""
    copy = DictionaryObject()
    for key in source.keys():
        copy[NameObject(key)] = source.raw_get(key)
    return copy


def _with_appended(
    source: DictionaryObject,
    key: str,
    item: PdfObject,
    rewrites: dict[int, tuple[int, PdfObject]],
) -> DictionaryObject:
    """Copies ``source`` adding ``item`` to the array ``key``.

    If the array is an indirect object, that object is rewritten (noted in
    ``rewrites``) and the dictionary keeps its reference.
    """
    copy = _copy_dict(source)
    existing = source.raw_get(key) if key in source else None
    if existing is None:
        copy[NameObject(key)] = ArrayObject([item])
    elif isinstance(existing, IndirectObject):
        items = list(existing.get_object())
        items.append(item)
        rewrites[existing.idnum] = (existing.generation, ArrayObject(items))
    else:
        items = list(existing)
        items.append(item)
        copy[NameObject(key)] = ArrayObject(items)
    return copy


def _object_bytes(number: int, generation: int, body: bytes) -> bytes:
    return b"%d %d obj\n" % (number, generation) + body + b"\nendobj\n"


def _pdf_date(moment: datetime) -> bytes:
    return moment.strftime("(D:%Y%m%d%H%M%SZ)").encode("ascii")


def _xref_groups(numbers: list[int]) -> list[tuple[int, int]]:
    """Groups consecutive object numbers as (first, count)."""
    groups: list[tuple[int, int]] = []
    for number in sorted(numbers):
        if groups and groups[-1][0] + groups[-1][1] == number:
            groups[-1] = (groups[-1][0], groups[-1][1] + 1)
        else:
            groups.append((number, 1))
    return groups


def sign_pdf(
    pdf: bytes,
    build_cms: Callable[[bytes], bytes],
    reserve: int = SIGNATURE_RESERVE,
    now: datetime | None = None,
) -> bytes:
    """Returns ``pdf`` with a PAdES signature added as an incremental update.

    ``build_cms`` receives the bytes covered by the signature (``/ByteRange``) and
    returns the detached CAdES signature in DER.
    """
    if not pdf.startswith(b"%PDF-"):
        raise ValueError(t("el archivo no es un PDF"))
    moment = (now or datetime.now(UTC)).astimezone(UTC)

    try:
        reader = PdfReader(io.BytesIO(pdf))
        if reader.is_encrypted:
            raise ValueError(t("los PDF cifrados no están soportados"))
        trailer = reader.trailer
        root_ref = trailer.raw_get("/Root")
        catalog = reader.root_object
        size = int(trailer["/Size"])
        page = reader.pages[0]
        page_ref = page.indirect_reference
    except ValueError:
        raise
    except (PyPdfError, KeyError, IndexError, AttributeError, TypeError) as error:
        raise ValueError(t("PDF no válido o no soportado ({error})", error=error)) from error
    if not isinstance(root_ref, IndirectObject) or page_ref is None:
        raise ValueError(t("estructura de PDF no soportada (catálogo o página sin referencia)"))

    previous = _STARTXREF.findall(pdf)
    if not previous:
        raise ValueError(t("el PDF no tiene startxref"))
    previous_offset = int(previous[-1])
    uses_xref_stream = pdf[previous_offset : previous_offset + 4] != b"xref"

    signature_number = size
    field_number = size + 1
    xref_number = size + 2 if uses_xref_stream else None
    new_size = size + (3 if uses_xref_stream else 2)
    field_ref = IndirectObject(field_number, 0, reader)

    rewrites: dict[int, tuple[int, PdfObject]] = {}
    page_copy = _with_appended(page, "/Annots", field_ref, rewrites)
    rewrites[page_ref.idnum] = (page_ref.generation, page_copy)

    acro_raw = catalog.raw_get("/AcroForm") if "/AcroForm" in catalog else None
    if acro_raw is None:
        acro_copy = DictionaryObject()
        acro_copy[NameObject("/Fields")] = ArrayObject([field_ref])
    else:
        acro_copy = _with_appended(acro_raw.get_object(), "/Fields", field_ref, rewrites)
    acro_copy[NameObject("/SigFlags")] = NumberObject(3)
    if isinstance(acro_raw, IndirectObject):
        rewrites[acro_raw.idnum] = (acro_raw.generation, acro_copy)
    else:
        catalog_copy = _copy_dict(catalog)
        catalog_copy[NameObject("/AcroForm")] = acro_copy
        rewrites[root_ref.idnum] = (root_ref.generation, catalog_copy)

    signature_body = (
        b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached"
        b" /ByteRange [0 %10d %10d %10d] /M " % (0, 0, 0)
        + _pdf_date(moment)
        + b" /Contents <"
        + b"0" * (reserve * 2)
        + b"> >>"
    )
    field_body = (
        b"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature%d)"
        b" /V %d 0 R /Rect [0 0 0 0] /F 132 /P %d %d R >>"
        % (field_number, signature_number, page_ref.idnum, page_ref.generation)
    )

    output = bytearray(pdf)
    if not pdf.endswith(b"\n"):
        output += b"\n"
    offsets: dict[int, int] = {}
    generations: dict[int, int] = {}

    def append_object(number: int, generation: int, body: bytes) -> int:
        offsets[number] = len(output)
        generations[number] = generation
        start = len(output)
        output.extend(_object_bytes(number, generation, body))
        return start

    signature_start = append_object(signature_number, 0, signature_body)
    append_object(field_number, 0, field_body)
    for number in sorted(rewrites):
        generation, obj = rewrites[number]
        append_object(number, generation, _serialize(obj))

    trailer_extra = b""
    for key in ("/Info", "/ID"):
        if key in trailer:
            trailer_extra += b" " + key.encode("ascii") + b" " + _serialize(trailer.raw_get(key))

    xref_offset = len(output)
    if uses_xref_stream:
        offsets[xref_number] = xref_offset
        generations[xref_number] = 0
        groups = _xref_groups(list(offsets))
        entries = b""
        for first, count in groups:
            for number in range(first, first + count):
                entries += b"\x01" + offsets[number].to_bytes(4, "big")
                entries += generations[number].to_bytes(2, "big")
        index = b" ".join(b"%d %d" % group for group in groups)
        stream_dict = (
            b"<< /Type /XRef /Size %d /W [1 4 2] /Index [%s] /Root %d %d R /Prev %d%s /Length %d >>"
            % (
                new_size, index, root_ref.idnum, root_ref.generation,
                previous_offset, trailer_extra, len(entries),
            )
        )
        append_object(xref_number, 0, stream_dict + b"\nstream\n" + entries + b"\nendstream")
    else:
        output += b"xref\n"
        for first, count in _xref_groups(list(offsets)):
            output += b"%d %d\n" % (first, count)
            for number in range(first, first + count):
                output += b"%010d %05d n \n" % (offsets[number], generations[number])
        output += (
            b"trailer\n<< /Size %d /Root %d %d R /Prev %d%s >>\n"
            % (new_size, root_ref.idnum, root_ref.generation, previous_offset, trailer_extra)
        )
    output += b"startxref\n%d\n%%%%EOF\n" % xref_offset

    # Exact position of the /Contents value and padding of /ByteRange (same width).
    contents_mark = bytes(output).index(b"/Contents <", signature_start)
    contents_start = contents_mark + len(b"/Contents ")
    contents_end = contents_start + 1 + reserve * 2 + 1
    byte_range = b"/ByteRange [0 %10d %10d %10d]" % (
        contents_start, contents_end, len(output) - contents_end,
    )
    placeholder = b"/ByteRange [0 %10d %10d %10d]" % (0, 0, 0)
    range_position = bytes(output).index(placeholder, signature_start)
    output[range_position : range_position + len(placeholder)] = byte_range

    signed_content = bytes(output[:contents_start]) + bytes(output[contents_end:])
    signature = build_cms(signed_content)
    if len(signature) > reserve:
        raise ValueError(
            t(
                "la firma ocupa {size} bytes y solo hay {reserve} reservados en el PDF",
                size=len(signature),
                reserve=reserve,
            )
        )
    hex_signature = signature.hex().upper().encode("ascii").ljust(reserve * 2, b"0")
    output[contents_start + 1 : contents_start + 1 + reserve * 2] = hex_signature
    return bytes(output)


def _reachable_byte_ranges(pdf: bytes) -> set[tuple[int, int, int, int]]:
    """``/ByteRange`` values of the signatures a PDF reader would find: those of signature
    fields reachable from ``/AcroForm`` whose ``/V`` is a signature dictionary."""
    try:
        reader = PdfReader(io.BytesIO(pdf))
        acroform = reader.root_object.get("/AcroForm")
        pending = list(acroform.get_object().get("/Fields", [])) if acroform is not None else []
        seen: set[int] = set()
        found: set[tuple[int, int, int, int]] = set()
        while pending:
            ref = pending.pop()
            if isinstance(ref, IndirectObject):
                if ref.idnum in seen:
                    continue
                seen.add(ref.idnum)
            field = ref.get_object()
            pending.extend(field.get("/Kids", []))
            value = field.get("/V")
            value = value.get_object() if value is not None else None
            if isinstance(value, DictionaryObject) and "/ByteRange" in value:
                numbers = tuple(int(n) for n in value["/ByteRange"])  # type: ignore[attr-defined]
                if len(numbers) == 4:
                    found.add(numbers)
        return found
    except (PyPdfError, KeyError, IndexError, AttributeError, TypeError, ValueError) as error:
        raise ValueError(t("PDF no válido o no soportado ({error})", error=error)) from error


def extract_pdf_signatures(pdf: bytes) -> list[PdfSignature]:
    """Locates a PDF's signatures and returns their CMS and the bytes they cover.

    Raises ``ValueError`` if a signature is malformed: for example, if the
    gap of ``/ByteRange`` does not match the ``/Contents`` value exactly,
    or if uncovered content remains after the last signature.
    """
    signatures: list[PdfSignature] = []
    reachable = _reachable_byte_ranges(pdf)
    textual: set[tuple[int, int, int, int]] = set()
    for match in _BYTE_RANGE.finditer(pdf):
        first, gap_start, gap_end, tail = (int(group) for group in match.groups())
        if (first, gap_start, gap_end, tail) not in reachable:
            # Text that looks like a /ByteRange but belongs to no signature field (inside a
            # stream, a comment, an orphan object): a PDF reader does not see a signature here.
            continue
        textual.add((first, gap_start, gap_end, tail))
        if first != 0 or gap_start >= gap_end or gap_end + tail > len(pdf):
            raise ValueError(t("/ByteRange de la firma fuera de los límites del archivo"))
        gap = pdf[gap_start:gap_end]
        if len(gap) < 4 or gap[:1] != b"<" or gap[-1:] != b">":
            raise ValueError(t("el hueco del /ByteRange no es el valor hexadecimal de /Contents"))
        if not re.search(rb"/Contents\s*$", pdf[max(0, gap_start - 40) : gap_start]):
            raise ValueError(t("el hueco del /ByteRange no corresponde a /Contents de la firma"))

        object_start = max(pdf.rfind(b" obj", 0, match.start()), 0)
        object_end = pdf.find(b"endobj", gap_end)
        if object_end < 0:
            object_end = min(len(pdf), gap_end + 2000)
        header = pdf[object_start : gap_start] + pdf[gap_end:object_end]
        sub_filter_match = _SUB_FILTER.search(header)
        sub_filter = sub_filter_match.group(1).decode("latin-1") if sub_filter_match else ""

        try:
            raw = bytes.fromhex(gap[1:-1].decode("ascii"))
            der = cms.ContentInfo.load(raw).dump()
        except Exception as error:
            raise ValueError(
                t("/Contents no contiene una firma CMS válida ({error})", error=error)
            ) from error

        signatures.append(
            PdfSignature(
                sub_filter=sub_filter,
                cms=der,
                signed_content=pdf[:gap_start] + pdf[gap_end : gap_end + tail],
                range_end=gap_end + tail,
            )
        )

    if reachable - textual:
        raise ValueError(t("hay firmas en objetos comprimidos, que no están soportadas"))
    if not signatures:
        raise ValueError(t("el PDF no contiene ninguna firma"))

    last_end = max(signature.range_end for signature in signatures)
    if last_end != len(pdf):
        raise ValueError(
            t(
                "el PDF tiene {count} bytes añadidos después de la última firma",
                count=len(pdf) - last_end,
            )
        )
    return signatures
