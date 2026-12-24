# Import a VPN profile from a file

[Русский](vpn-file-import.md)

On the **VPN** page, select **From file**, choose a text profile and check that its contents appear in the form. Change the group name if needed, then select **Import**. Choosing a file fills the form; it does not connect the VPN.

- ZHub reads UTF-8 files and UTF-16 LE/BE files with a byte-order mark (BOM). The extension does not determine the format: a supported text profile can be named `work.conf`, `profile.ovpn`, `export.vpn` or have no extension.
- The file picker reads up to 16 MiB of source bytes. An empty file or malformed text marked with a BOM will not fill the form. If the export uses another text encoding, save a **copy** as UTF-8 and try again. Renaming a ZIP or another binary file to `.conf` does not convert it.
- If the dialog opened but you saw an error after choosing the file, check that error **before** selecting Import. A file that cannot be read will not replace text already in the form.
- If every profile is rejected because of a format error, the text and name stay in the form so you can correct them. If some profiles were accepted, review the rejected entries and do not import the successful ones again.

Each source document can contain up to 1000 entries. Larger documents are rejected in full; this is not a limit on your saved library. Each import request processes up to 20 subscription sources and reports the rest as skipped.

**The file opened, but the import is too large.** The importer accepts up to 24 MiB of decoded UTF-8 text. On Linux, when connected to `zhub-daemon`, the entire JSON request must also fit within 2 MiB, including escaping, the name and other request fields. A file under 2 MiB can therefore open in the form but still be too large to submit. If an export contains independent profiles, export them separately or in smaller groups. Do not cut a single profile, container or backup into arbitrary pieces.

If the problem persists, report the ZHub version, operating system version and the step that failed: **the dialog did not open**, **the file was not visible**, **its text did not appear after selection**, or **the importer rejected it**. Include the extension, encoding if known, and the error message with private details removed. Do not send complete configurations, private keys, passwords or active subscription links.
