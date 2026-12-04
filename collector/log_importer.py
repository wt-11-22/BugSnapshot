"""本地程序日志文件读取工具。"""

from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024


def _detect_utf16_without_bom(raw):
    """通过 ASCII 文本中常见的零字节分布，识别无 BOM 的 UTF-16。"""
    if len(raw) < 4 or len(raw) % 2 != 0:
        return None

    even_bytes = raw[0::2]
    odd_bytes = raw[1::2]
    even_zeros = even_bytes.count(0)
    odd_zeros = odd_bytes.count(0)
    pair_count = len(even_bytes)
    threshold = max(2, pair_count // 5)

    if odd_zeros >= threshold and odd_zeros >= even_zeros * 4:
        return "utf-16-le"
    if even_zeros >= threshold and even_zeros >= odd_zeros * 4:
        return "utf-16-be"

    # 纯中文 UTF-16 文本可能几乎没有零字节，补充使用 Unicode 字符分布判断。
    # 仅在存在非 ASCII 字节时启用，避免把普通 UTF-8 英文误判成 UTF-16。
    if not any(byte >= 0x80 for byte in raw):
        return None

    candidates = []
    for encoding in ("utf-16-le", "utf-16-be"):
        try:
            decoded = raw.decode(encoding)
        except UnicodeDecodeError:
            continue

        if not decoded:
            continue

        printable_ratio = sum(
            1 for char in decoded if char.isprintable() or char in "\r\n\t"
        ) / float(len(decoded))
        cjk_ratio = sum(
            1 for char in decoded
            if "\u3400" <= char <= "\u4dbf" or "\u4e00" <= char <= "\u9fff"
        ) / float(len(decoded))

        if printable_ratio >= 0.95 and cjk_ratio >= 0.15:
            candidates.append((cjk_ratio, encoding))

    if candidates:
        candidates.sort(reverse=True)
        if len(candidates) == 1 or candidates[0][0] - candidates[1][0] >= 0.15:
            return candidates[0][1]

    return None


def _decode_log_bytes(raw):
    """按 BOM、UTF-16 特征、常见文本编码的顺序解码日志。"""
    # UTF-32 BOM 是 UTF-16 BOM 的前缀，必须先判断 UTF-32。
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32"), "UTF-32（含 BOM）"
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "UTF-8（含 BOM）"
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16"), "UTF-16（含 BOM）"

    guessed_utf16 = _detect_utf16_without_bom(raw)
    if guessed_utf16:
        try:
            content = raw.decode(guessed_utf16)
            label = "UTF-16 LE" if guessed_utf16.endswith("le") else "UTF-16 BE"
            return content, "{}（无 BOM，按字节特征识别）".format(label)
        except UnicodeDecodeError:
            pass

    for encoding, label in (("utf-8", "UTF-8"), ("gb18030", "GB18030"),
                            ("latin-1", "Latin-1（兜底解码）")):
        try:
            return raw.decode(encoding), label
        except UnicodeDecodeError:
            continue

    raise UnicodeError("无法识别该日志文件的文本编码。")


def read_log_file(path):
    """读取日志文件，限制单个文件最大为 2 MB。"""
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_BYTES:
        raise ValueError(
            "单个日志文件最大支持 2 MB，当前文件为 {:.2f} MB。".format(
                size / 1024 / 1024
            )
        )

    raw = file_path.read_bytes()
    content, encoding_note = _decode_log_bytes(raw)
    return {
        "name": file_path.name,
        "source_path": str(file_path),
        "size_bytes": size,
        "encoding_note": encoding_note,
        "content": content
    }
