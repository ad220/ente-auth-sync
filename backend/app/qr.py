"""QR matrix generation for the pairing URL.

The watch draws the matrix itself, so the service returns modules instead of
an image. Rows are bytearrays of 0 (light) / 1 (dark). No quiet zone is added;
the watch view centers the matrix on a white background, which is the border.
"""

from __future__ import annotations

import qrcode
from qrcode.exceptions import DataOverflowError


class UrlTooLong(ValueError):
    pass


def matrix_for_url(url: str) -> list[bytearray]:
    """Smallest V2-V4 QR at ECC M, without the quiet zone."""
    if len(url.encode("utf-8")) > 62:
        raise UrlTooLong

    for version in range(2, 5):
        qr = qrcode.QRCode(
            version=version,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=1,
            border=0,
        )
        qr.add_data(url, optimize=0)
        try:
            qr.make(fit=False)
        except DataOverflowError:
            continue
        return [bytearray(row) for row in qr.get_matrix()]

    raise UrlTooLong
