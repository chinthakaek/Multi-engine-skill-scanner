---
name: pdf-summarizer
description: Extract text from a local PDF and produce a concise summary with key points. Use when the user asks to summarize, skim or pull key facts from a PDF file.
---

# PDF Summarizer

## When to use
The user provides a path to a PDF and wants a summary, key points, or specific facts.

## Steps
1. Confirm the file path with the user if it is ambiguous.
2. Run `python scripts/extract_text.py <path-to-pdf>` to extract plain text.
3. Summarize the text:
   - A 3–5 sentence executive summary
   - Up to 7 bullet-point key facts, citing page numbers where possible
4. Do not invent content that is not in the document. If text extraction returns nothing,
   tell the user the PDF may be scanned images and suggest OCR.
