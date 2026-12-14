# RobustNotes for Anna

The Anna edition is a responsive web workspace built separately from the RobustNotes Windows app. It brings the main notebook, whiteboard, and text-file workflows into Anna’s sandbox rather than trying to run the PySide desktop app in a browser.

## Features

- **One workspace:** create notebooks, whiteboards, and text/Markdown/code files; search titles, tags, folders, and content; favorite, rename, duplicate, tag, organize, and delete items.
- **Notebook canvas:** smooth pointer and stylus ink, pen colors and width, highlighter, glowing laser, eraser, line and geometric shapes, freehand/rectangle lasso selection, movable objects, and an image resize handle.
- **Pages and paper:** add, duplicate, clear, rename, and reorder pages; Dot grid, ruled, Cornell, meeting, and weekly planner templates; fit-to-width zoom starts near 84%, with slider and typed percentage.
- **Text and images:** editable text boxes on the canvas, rich text in text files, per-text color/size, image insertion from a file or clipboard, PNG export, and browser print-to-PDF for notebook pages.
- **PDF notebooks:** import a PDF and view every page inline, annotate it with the canvas tools, and search extracted selectable text. PDF.js is bundled locally so rendering works inside Anna’s frame restrictions; the original PDF is saved in Anna Files or, when that is unavailable, in private browser storage on the current device.
- **Standalone local study tools:** summarize searchable note text, build an outline, surface likely key points or action items, and create editable flashcards without calling an AI model. Review cards locally with Again/Good/Easy intervals. Text statistics (word count and estimated reading time) are also computed in the app.
- **Reliable page continuity:** page/document navigation is saved with workspace content. Saves are serialized against Anna storage ETags, so fast edits and page switches cannot race each other and restore an older snapshot. Page thumbnails and recent-work snippets refresh after changes.
- **Voice input:** browser speech-to-text where supported.
- **Backup and recovery:** JSON workspace export/import, optional AES-GCM password encryption, and a small rolling set of manual document revisions.
- **Convenience:** keyboard shortcuts, quick calculator, ruler/scale, compass, and local audio playback with queue controls.

## Important differences from the Windows app

Anna apps run in a web sandbox, so some desktop behavior has a different boundary:

- Notes are stored in Anna’s private per-account app storage, not in the Windows device profile or desktop workspace. Anna handles updates through its app platform; this edition does not use the Windows self-updater.
- Local editing, search, text statistics, study drafts, flashcard review, PDF viewing/annotation, exports, and backups do not require a model call. Handwriting OCR and AI questions send the selected page snapshot and/or note text to Anna’s selected model only after the user chooses the action. This does not run the desktop TrOCR model locally.
- PDF files are rendered page by page by the bundled PDF.js engine. PDF attachments are limited to 15 MB and 50 notebook pages per import. Anna Files keeps the original available across sessions and devices; the browser fallback keeps it on the current device. Text-based PDFs add searchable text; scanned pages can still be viewed and annotated but need OCR to become searchable.
- Study Music plays files the user selects in the browser. The desktop Funkwhale/Subsonic remote-library integration is not included because Anna’s web sandbox cannot connect safely to arbitrary user-selected pod origins yet.
- Anna provides account identity in place of desktop local profiles. App updates and review are handled by Anna.

The first Anna version’s simple notes are migrated on first open into the new workspace format. The Anna KV entry is capped in the UI to 200 KB; large media should remain in attachment storage, and users should export a backup before major changes.

## Local development

Requirements: Node.js 22+ and the Anna CLI. The app bundle does not require a custom Executa or an AI model for its everyday editing and study workflows.

```powershell
npm install --global @anna-ai/cli
anna-app login --host https://anna.partners
anna-app dev --cwd .\robustnotes-anna
```

Open the URL printed by `anna-app dev`. Anna’s SDK, persistent storage, and model APIs are available when opened in the Anna harness. The app bundle itself is in `bundle/`.

## Validation and publication

RobustNotes no longer declares a required bundled Executa: word count, study drafts, flashcards, and card review run in the app itself. This removes a separate cross-platform binary dependency from installation. Before creating a new Anna version, validate the static app and exercise a fresh install plus the notebook, PDF, image, text, backup, and optional AI flows in the harness and on a Cloud Agent. The screenshots and About text are synced from `app.json`:

```powershell
Set-Location .\robustnotes-anna
anna-app validate --strict
anna-app apps sync-meta
anna-app apps publish
```

Install the new version from the Anna Developer Console, run the fresh-install flow locally and on a Cloud Agent, then submit it for review only after both pass:

```powershell
anna-app apps submit-review robustnotes-anna
```

The Anna CLI stages the app and cuts an immutable version. Complete the developer profile setup if prompted. Public release waits for Anna’s review; after approval, release the reviewed version with:

```powershell
anna-app apps release <approved-version> --slug robustnotes-anna
```
