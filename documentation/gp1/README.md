# GP-1 Documentation (build source)

Build the report:

    cd doc
    node build.cjs out.docx
    powershell -File finalize.ps1 -In out.docx -OutDocx ../Sential-AI-GP1-Documentation.docx -OutPdf ../Sential-AI-GP1-Documentation.pdf

- `doc/ch*.cjs` : chapters (docx-js). `doc/lib.cjs` : shared helpers.
- `doc/stats.json`, `doc/endpoints.json` : numbers injected from the live database/routes.
- `figs/*.cjs` : figure/diagram generators; `figs/*.png` : rendered figures used by the report.

The final `Sential-AI-GP1-Documentation.docx` / `.pdf` live in `public/`.
