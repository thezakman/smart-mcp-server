# Organizer and screenshot evidence

Read this reference when preserving an exchange in Organizer or when the user explicitly requests an image of Burp.

## Preserve an exchange in Organizer

`save_exchange_to_organizer` copies an already captured exchange without sending new target traffic. Use a `source` and ID accepted by the live schema; never derive the ID from a list position.

The current tool returns a textual save confirmation, not the new Organizer item's native ID. To establish traceability:

1. Record the source type and source ID before saving.
2. Save the exchange with a distinctive note or highlight when appropriate.
3. Refresh `list_organizer_items`, inspect plausible new entries, and retrieve the candidate with `get_organizer_items_by_id`.
4. Confirm the request/response and note match. If identical duplicates make the new item ambiguous, report that ambiguity instead of assigning an unverified ID.

Montoya does not expose Organizer Collection names, membership, creation, or movement. Saving an exchange therefore does not prove that it belongs to a requested Collection. If Collection placement matters, verify the visible Collection and item in the Burp UI after manual or available UI-assisted placement. Notes and highlights help organization but do not prove Collection membership, impact, or screenshot identity.

Do not replace an original response with a replayed response and present it as the earlier capture. Keep capture provenance explicit.

## Capture the Burp UI with the optional companion

Read Burp's `get_evidence_capture_guide` and the connected screenshot companion's live capture guide/status tools. The connected schemas are authoritative; do not assume a companion version, storage directory, or argument set from this repository.

1. Identify and select the exact Burp tab or Organizer item. Do not resend a request merely to create an image.
2. Resolve the intended OS window through the companion. OS window identifiers are not Burp tab or item IDs.
3. Capture a non-persistent, uncropped preview and inspect the returned pixels. Accessibility metadata and successful Burp selection do not replace visual confirmation.
4. Derive a fresh crop from that preview. Do not reuse coordinates or a fixed profile unless the user explicitly requested it and it still fits.
5. Follow the companion's confirmation flow and let the user approve or adjust the crop. Do not confirm on the user's behalf.
6. Reconcile timeout or cancellation through the companion's status before retrying. An approved selection is not necessarily a persisted file.
7. Retrieve and inspect the saved image before reporting success. Record the returned artifact identifier or path and relevant Burp native ID.

Some companions save from a frozen preview while others recapture after confirmation. Follow the connected guide and refresh the preview whenever the Burp content changed. For batches, select, preview, confirm, and verify each item separately; matching case labels or different hashes do not prove correct content.

If no screenshot companion or image-capable tool is available, finish the native Burp preparation and state that visual capture or verification remains pending. Do not install or launch a companion silently.
