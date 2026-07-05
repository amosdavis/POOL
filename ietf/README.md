# IETF Internet-Draft for POOL

`draft-davis-pool-NN.xml` (highest `NN` is current) is the xml2rfc v3
source for the POOL protocol Internet-Draft, generated from
`spec/PROTOCOL.md`. The `.txt` and `.html` renderings are produced with:

```sh
pip install xml2rfc
xml2rfc --text --html draft-davis-pool-NN.xml
```

Revision `-03` is the current posted revision at
<https://datatracker.ietf.org/doc/draft-davis-pool/>.

## Submitting a new revision to datatracker.ietf.org

1. Bump `docName`/`seriesInfo` to the next revision (the API rejects
   anything other than posted revision + 1), update the `<date>`, and
   re-render.
2. Submit non-interactively (the datatracker account for the author
   email already exists):

   ```sh
   curl -X POST https://datatracker.ietf.org/api/submission \
     -F "user=adavi068@gmail.com" \
     -F "xml=@draft-davis-pool-NN.xml"
   ```

   or upload manually at <https://datatracker.ietf.org/submit/>.
3. The tool runs validation/idnits checks; fix and re-submit if anything
   is flagged (this source renders clean with xml2rfc 3.34.0).
4. Approve the new revision via the confirmation email sent to the
   author address, or the submission status URL returned by the API.
   Posting is immediate after approval.

Notes:

- Submission implies agreement to BCP 78/79 (IETF Note Well): the text
  becomes a permanent, public IETF contribution.
- Drafts expire ~6 months after their date; refresh by submitting the
  next revision before expiry (`-03` is dated 4 July 2026, so it expires
  5 January 2027).
- Around IETF meetings there is a submission blackout: for IETF 126 the
  cutoff is 2026-07-06 23:59 UTC; after that, submissions reopen when the
  meeting starts.
