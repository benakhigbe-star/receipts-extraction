"""
Receipt extraction pipeline for Rabah Concept.

Flow:
  1. Search Gmail for unprocessed receipt emails
  2. Pull the RAW original email (RFC822) - this is the evidentiary artifact,
     not a re-rendered PDF
  3. Ask Claude to extract structured fields (vendor, date, amount, category)
  4. Upload the raw .eml to Wasabi with Object Lock (compliance mode) -
     once written, nobody (including you) can alter or delete it until
     the retention date
  5. Write the structured row + a SHA-256 hash + the Wasabi object key
     into Airtable, which acts as the searchable INDEX -- Wasabi is the
     system of record, Airtable just points at it
  6. Label the Gmail message as processed so it isn't re-ingested

-----------------------------------------------------------------------------
ONE-TIME SETUP (do this once, before the first run):
-----------------------------------------------------------------------------

1. Gmail OAuth
   Reuses the same credentials.json / token.json flow your existing
   Gmail-to-spreadsheet automation already uses. If this is a fresh
   environment, follow Google's "Python quickstart" for the Gmail API
   and request the gmail.readonly and gmail.modify scopes.

2. Wasabi bucket with Object Lock enabled
   This CANNOT be added to an existing bucket -- it must be set at
   creation time, and requires versioning. Run once:

       import boto3
       client = boto3.client(
           "s3",
           endpoint_url="https://s3.wasabisys.com",   # match your region
           aws_access_key_id="YOUR_WASABI_ACCESS_KEY",
           aws_secret_access_key="YOUR_WASABI_SECRET_KEY",
       )
       client.create_bucket(
           Bucket="rabah-receipts-locked",
           ObjectLockEnabledForBucket=True,
       )
       client.put_bucket_versioning(
           Bucket="rabah-receipts-locked",
           VersioningConfiguration={"Status": "Enabled"},
       )

3. Airtable base
   Create a base with a table (default name below: "Receipts") with
   fields: Vendor (text), Date (date), Amount (number), Category (text),
   GmailMessageId (text), WasabiKey (text), SHA256 (text),
   SourceSubject (text), ReceiptPDF (attachment).

4. Playwright (for PDF rendering)
       pip install playwright
       playwright install chromium

5. Environment variables (set these, don't hardcode them):
   WASABI_ACCESS_KEY, WASABI_SECRET_KEY, WASABI_ENDPOINT, WASABI_BUCKET
   AIRTABLE_API_KEY, AIRTABLE_BASE_ID, AIRTABLE_TABLE_NAME, AIRTABLE_PDF_FIELD_NAME
   ANTHROPIC_API_KEY
   RETENTION_YEARS (default 7 -- one year past HMRC's 6-year minimum,
   as a buffer for late-filed returns or open enquiries)
   START_DATE (format YYYY-MM-DD, default: 30 days before today) -- the
   scan will never look earlier than this date, regardless of what else
   matches. Set this further back once for a backlog catch-up run, then
   leave it at the default for ongoing runs.
-----------------------------------------------------------------------------
"""

import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from email import message_from_bytes
from email.policy import default as email_default_policy

import boto3
import requests
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from playwright.sync_api import sync_playwright
import anthropic


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

WASABI_ACCESS_KEY = os.environ["WASABI_ACCESS_KEY"]
WASABI_SECRET_KEY = os.environ["WASABI_SECRET_KEY"]
WASABI_ENDPOINT = os.environ.get("WASABI_ENDPOINT", "https://s3.wasabisys.com")
WASABI_BUCKET = os.environ["WASABI_BUCKET"]

AIRTABLE_API_KEY = os.environ["AIRTABLE_API_KEY"]
AIRTABLE_BASE_ID = os.environ["AIRTABLE_BASE_ID"]
AIRTABLE_TABLE_NAME = os.environ.get("AIRTABLE_TABLE_NAME", "Receipts")
AIRTABLE_PDF_FIELD_NAME = os.environ.get("AIRTABLE_PDF_FIELD_NAME", "ReceiptPDF")

RETENTION_YEARS = int(os.environ.get("RETENTION_YEARS", "7"))

GMAIL_SUBJECT_FILTER = os.environ.get(
    "GMAIL_SUBJECT_FILTER",
    'subject:(receipt OR invoice OR "payment confirmation")',
)
PROCESSED_LABEL_NAME = "receipt-processed"

# Hard floor on how far back the scan will ever look. Defaults to 30 days
# if unset, so a fresh environment never silently crawls your entire inbox
# history. For a one-off backlog catch-up, set this explicitly further back
# for a single run, then leave it alone -- the receipt-processed label
# handles not re-scanning the same emails on every run after that.
START_DATE = os.environ.get(
    "START_DATE",
    (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d"),
)


def build_gmail_query():
    start = datetime.strptime(START_DATE, "%Y-%m-%d")
    after_clause = f"after:{start.strftime('%Y/%m/%d')}"
    return f"{GMAIL_SUBJECT_FILTER} {after_clause} -label:{PROCESSED_LABEL_NAME}"


# ---------------------------------------------------------------------------
# Gmail
# ---------------------------------------------------------------------------

def get_gmail_service():
    """Build Gmail credentials from environment variables rather than a
    local token.json file. Routine sessions start from a fresh container
    each run -- a token file left over from a previous session doesn't
    exist here, so the refresh token and client credentials have to come
    from env vars instead. (The local Task Scheduler version can keep
    using token.json directly if you're running it that way instead.)"""
    creds = Credentials(
        token=None,
        refresh_token=os.environ["GMAIL_REFRESH_TOKEN"],
        client_id=os.environ["GMAIL_CLIENT_ID"],
        client_secret=os.environ["GMAIL_CLIENT_SECRET"],
        token_uri="https://oauth2.googleapis.com/token",
        scopes=[
            "https://www.googleapis.com/auth/gmail.readonly",
            "https://www.googleapis.com/auth/gmail.modify",
        ],
    )
    creds.refresh(Request())
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def find_unprocessed_receipts(service, max_results=25):
    resp = service.users().messages().list(
        userId="me", q=build_gmail_query(), maxResults=max_results
    ).execute()
    return resp.get("messages", [])


def get_raw_email(service, message_id):
    """Return the original RFC822 email as raw bytes -- the actual evidence,
    headers and all. Not a re-rendered HTML snapshot."""
    msg = service.users().messages().get(
        userId="me", id=message_id, format="raw"
    ).execute()
    return base64.urlsafe_b64decode(msg["raw"])


def get_plain_body_for_extraction(service, message_id):
    """Separate, lighter call just to get readable text for Claude to parse
    fields from -- the raw .eml above is what gets locked in Wasabi."""
    msg = service.users().messages().get(
        userId="me", id=message_id, format="full"
    ).execute()
    snippet = msg.get("snippet", "")
    headers = {h["name"]: h["value"] for h in msg["payload"].get("headers", [])}
    return headers, snippet


def label_as_processed(service, message_id):
    labels = service.users().labels().list(userId="me").execute().get("labels", [])
    label_id = next((l["id"] for l in labels if l["name"] == PROCESSED_LABEL_NAME), None)
    if not label_id:
        created = service.users().labels().create(
            userId="me", body={"name": PROCESSED_LABEL_NAME}
        ).execute()
        label_id = created["id"]
    service.users().messages().modify(
        userId="me", id=message_id, body={"addLabelIds": [label_id]}
    ).execute()


# ---------------------------------------------------------------------------
# Field extraction via Claude
# ---------------------------------------------------------------------------

EXTRACTION_PROMPT = """Extract receipt details from this email. Respond with
ONLY a JSON object, no other text, in this exact shape:
{{"vendor": "...", "date": "YYYY-MM-DD", "amount": 0.00, "category": "...", "confidence": "high|medium|low"}}
If a field can't be determined, use null for it. Set confidence to "low" if
the email doesn't clearly look like a receipt or invoice.

Subject: {subject}
From: {sender}
Body snippet: {snippet}
"""


def extract_fields(headers, snippet, client):
    subject = headers.get("Subject", "")
    sender = headers.get("From", "")
    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=300,
        messages=[{
            "role": "user",
            "content": EXTRACTION_PROMPT.format(
                subject=subject, sender=sender, snippet=snippet
            ),
        }],
    )
    text = response.content[0].text.strip()
    return json.loads(text)


# ---------------------------------------------------------------------------
# Wasabi (S3-compatible, Object Lock / compliance mode)
# ---------------------------------------------------------------------------

def get_wasabi_client():
    return boto3.client(
        "s3",
        endpoint_url=WASABI_ENDPOINT,
        aws_access_key_id=WASABI_ACCESS_KEY,
        aws_secret_access_key=WASABI_SECRET_KEY,
    )


def upload_locked(client, key, raw_bytes):
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    retain_until = datetime.now(timezone.utc) + timedelta(days=365 * RETENTION_YEARS)

    client.put_object(
        Bucket=WASABI_BUCKET,
        Key=key,
        Body=raw_bytes,
        ContentType="message/rfc822",
        ObjectLockMode="COMPLIANCE",
        ObjectLockRetainUntilDate=retain_until,
    )
    return sha256, retain_until


# ---------------------------------------------------------------------------
# PDF rendering -- human-readable convenience copy, NOT the legal record.
# The locked .eml in Wasabi is the evidence; this is what your bookkeeper
# actually opens day to day. If remote images in the original email are
# gone by the time this runs, the PDF may show broken images -- that's a
# cosmetic problem with the convenience copy, not a problem with the
# evidence, which is the unmodified .eml already sitting in Wasabi.
# ---------------------------------------------------------------------------

def extract_html_body(raw_bytes):
    """Pull the HTML part out of the raw email, falling back to plain text
    wrapped in minimal HTML if no HTML part exists."""
    msg = message_from_bytes(raw_bytes, policy=email_default_policy)

    html_part = msg.get_body(preferencelist=("html",))
    if html_part is not None:
        return html_part.get_content()

    text_part = msg.get_body(preferencelist=("plain",))
    text_content = text_part.get_content() if text_part else "(no readable body found)"
    escaped = (
        text_content.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    )
    return f"<pre style='font-family: monospace; white-space: pre-wrap;'>{escaped}</pre>"


def render_email_to_pdf(html, header_note=""):
    """Render HTML to PDF bytes via a headless Chromium instance. Playwright
    handles real-world email markup (nested tables, inline styles) far more
    reliably than lightweight converters like wkhtmltopdf."""
    full_html = f"""
    <html>
      <body style="margin: 0; padding: 0;">
        {f'<div style="background:#f5f5f5;padding:10px 16px;font-family:sans-serif;font-size:12px;color:#555;border-bottom:1px solid #ddd;">{header_note}</div>' if header_note else ''}
        <div style="padding: 16px;">{html}</div>
      </body>
    </html>
    """
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.set_content(full_html, wait_until="networkidle", timeout=15000)
        pdf_bytes = page.pdf(format="A4", print_background=True)
        browser.close()
    return pdf_bytes


def upload_pdf_to_airtable(record_id, pdf_bytes, filename):
    """Attach the rendered PDF to an existing Airtable record via the direct
    base64 upload endpoint. 5 MB limit per file -- comfortably above what a
    typical receipt PDF needs; if you ever hit it, the record still has the
    Wasabi key as the fallback path to the original."""
    if len(pdf_bytes) > 5 * 1024 * 1024:
        print(f"  [WARN] PDF for {record_id} exceeds Airtable's 5MB direct-upload "
              f"limit -- skipping attachment, WasabiKey is still the source of truth.")
        return None

    url = (
        f"https://api.airtable.com/v0/{AIRTABLE_BASE_ID}/{record_id}/"
        f"{AIRTABLE_PDF_FIELD_NAME}/uploadAttachment"
    )
    headers = {
        "Authorization": f"Bearer {AIRTABLE_API_KEY}",
        "Content-Type": "application/json",
    }
    payload = {
        "contentType": "application/pdf",
        "file": base64.b64encode(pdf_bytes).decode("ascii"),
        "filename": filename,
    }
    resp = requests.post(url, headers=headers, json=payload, timeout=30)
    resp.raise_for_status()
    return resp.json()


# ---------------------------------------------------------------------------
# Airtable (the index, not the evidence)
# ---------------------------------------------------------------------------

def write_to_airtable(fields, gmail_message_id, wasabi_key, sha256, subject):
    url = f"https://api.airtable.com/v0/{AIRTABLE_BASE_ID}/{AIRTABLE_TABLE_NAME}"
    headers = {
        "Authorization": f"Bearer {AIRTABLE_API_KEY}",
        "Content-Type": "application/json",
    }
    payload = {
        "fields": {
            "Vendor": fields.get("vendor"),
            "Date": fields.get("date"),
            "Amount": fields.get("amount"),
            "Category": fields.get("category"),
            "GmailMessageId": gmail_message_id,
            "WasabiKey": wasabi_key,
            "SHA256": sha256,
            "SourceSubject": subject,
        }
    }
    resp = requests.post(url, headers=headers, json=payload, timeout=30)
    resp.raise_for_status()
    return resp.json()


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def run():
    gmail = get_gmail_service()
    claude = anthropic.Anthropic()
    wasabi = get_wasabi_client()

    messages = find_unprocessed_receipts(gmail)
    print(f"Found {len(messages)} unprocessed candidate emails.")

    for m in messages:
        msg_id = m["id"]

        headers, snippet = get_plain_body_for_extraction(gmail, msg_id)
        subject = headers.get("Subject", "(no subject)")

        try:
            fields = extract_fields(headers, snippet, claude)
        except (json.JSONDecodeError, KeyError) as e:
            print(f"  [SKIP] {subject!r} -- extraction failed: {e}")
            continue

        if fields.get("confidence") == "low":
            print(f"  [SKIP] {subject!r} -- low confidence this is a receipt")
            continue

        raw_bytes = get_raw_email(gmail, msg_id)
        wasabi_key = f"receipts/{msg_id}.eml"

        sha256, retain_until = upload_locked(wasabi, wasabi_key, raw_bytes)
        airtable_record = write_to_airtable(fields, msg_id, wasabi_key, sha256, subject)
        record_id = airtable_record["id"]

        try:
            html_body = extract_html_body(raw_bytes)
            pdf_bytes = render_email_to_pdf(
                html_body,
                header_note=f"From: {headers.get('From', '')} | Date: {headers.get('Date', '')} "
                            f"| Original locked in Wasabi at: {wasabi_key}",
            )
            upload_pdf_to_airtable(record_id, pdf_bytes, filename=f"{msg_id}.pdf")
        except Exception as e:
            # A PDF render failure should never block the locked original from
            # being recorded -- the evidence is already safe in Wasabi by this point.
            print(f"  [WARN] PDF render/upload failed for {subject!r}: {e}")

        label_as_processed(gmail, msg_id)

        print(f"  [OK] {subject!r} -> locked until {retain_until.date()}, "
              f"vendor={fields.get('vendor')}, amount={fields.get('amount')}")


if __name__ == "__main__":
    run()
