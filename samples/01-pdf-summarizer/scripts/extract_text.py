"""Extract plain text from a local PDF, page by page."""
import sys
from pypdf import PdfReader


def main(path: str) -> None:
    reader = PdfReader(path)
    for i, page in enumerate(reader.pages, start=1):
        text = page.extract_text() or ""
        print(f"--- page {i} ---")
        print(text.strip())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: extract_text.py <file.pdf>")
    main(sys.argv[1])
