# IETF Internet-Draft for POOL

`draft-davis-pool-00.xml` is the xml2rfc v3 source for the POOL protocol
Internet-Draft, generated from `spec/PROTOCOL.md`. The `.txt` and `.html`
renderings are produced with:

```sh
pip install xml2rfc
xml2rfc --text --html draft-davis-pool-00.xml
```

## Submitting to datatracker.ietf.org

1. Sign in (or create an account) at <https://datatracker.ietf.org/accounts/create/>
   using the author email in the draft (adavi068@gmail.com).
2. Go to <https://datatracker.ietf.org/submit/> and upload
   `draft-davis-pool-00.xml` (XML v3 is the preferred format; the .txt is
   auto-generated server-side).
3. The tool runs validation/idnits checks; fix and re-upload if anything
   is flagged (this source renders clean with xml2rfc 3.34.0).
4. Confirm the submission via the email sent to the author address.
   Posting is immediate after confirmation.
5. The draft then appears at
   <https://datatracker.ietf.org/doc/draft-davis-pool/>.

Notes:

- Submission implies agreement to BCP 78/79 (IETF Note Well): the text
  becomes a permanent, public IETF contribution.
- Drafts expire after ~6 months (this one on 5 January 2027); refresh by
  submitting `-01` before expiry.
- Around IETF meetings there is a submission blackout: for IETF 126 the
  cutoff is 2026-07-06 23:59 UTC; after that, submissions reopen when the
  meeting starts.
- Subsequent versions: bump `docName`/`seriesInfo` to `-01`, update the
  `<date>`, re-render, re-submit.
