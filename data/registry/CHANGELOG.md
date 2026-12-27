# WebKnit Domain & Brand Registry Changelog

All additions, verifications, domain-policy updates, corrections, and removals affecting `data/registry/verified_brands.json`, `data/registry/brand_candidates_review.json`, and `data/registry/shared_hosting_providers.json` are documented chronologically here.

---

## [1.0.0] — 2026-11-20 (Block 5 Initial Verified Release)

### Added — Active Verified Brand Registry (`verified_brands.json`)
- **Total Active Verified Organisations**: `58` (exceeding the legacy Phase 1 count of 10; within the 40–60 Block 5 verification target).
- **Total Independently Verified Official Domains**: `101` (every entry verified against primary corporate, legal, security, documentation, regulatory, or `.gov.in` sources with `verification_status = "verified"` and `verified_at = "2026-11-20"`).
- **Revalidated Original 10 Organisations**: PayPal (`paypal.com`, `paypal.me`), Google (`google.com`, `about.google`, `gmail.com`, `youtube.com`), Microsoft (`microsoft.com`, `microsoftonline.com`, `live.com`, `outlook.com`, `office.com`, `cloud.microsoft`), Apple (`apple.com`, `icloud.com`), Amazon (`amazon.com`, `amazon.in`, `aws.amazon.com`, `primevideo.com`), GitHub (`github.com`), Netflix (`netflix.com`), LinkedIn (`linkedin.com`), JPMorgan Chase / Chase (`chase.com`, `jpmorganchase.com`, `jpmorgan.com`), Steam / Valve (`steampowered.com`, `steamcommunity.com`, `valvesoftware.com`).
- **Added 19 International Organisations**: Visa, Mastercard, Meta (grouped with product domains `facebook.com`, `instagram.com`, `whatsapp.com`, `threads.net`), X (`x.com`, `twitter.com`), Telegram (`telegram.org`), Discord (`discord.com`), Snapchat (`snapchat.com`, `snap.com`), Adobe, Dropbox, Zoom (`zoom.us`, `zoom.com`), Salesforce, Canva, Spotify, Booking.com, Airbnb (`airbnb.com`, `airbnb.co.in`), Uber, DHL, FedEx, UPS.
- **Added 12 Indian Banking Organisations (RBI `.bank.in` Compliant)**: State Bank of India, HDFC Bank, ICICI Bank, Axis Bank, Kotak Mahindra Bank, Punjab National Bank, Bank of Baroda, Canara Bank, Union Bank of India, IDFC FIRST Bank, YES BANK, IndusInd Bank — each verified with both its RBI Circular `RBI/2025-26/28` mandated `.bank.in` primary domain and its established official corporate/legacy domain.
- **Added 5 Indian Payment Organisations**: Paytm (`paytm.com`, `one97.com`), PhonePe (`phonepe.com`), Razorpay (`razorpay.com`), CRED (`cred.club`), and NPCI (`npci.org.in`) grouping official NPCI products BHIM (`bhimupi.org.in`) and RuPay (`rupay.co.in`) under one canonical parent entry.
- **Added 12 Indian Shopping, Telecom, Travel & Digital Public Infrastructure Organisations**: Flipkart, Myntra, Meesho, Swiggy, Zomato (`zomato.com`, `eternal.com`), Airtel (`airtel.in`), Jio (`jio.com`), Vodafone Idea / Vi (`myvi.in`), IRCTC (`irctc.co.in`), MakeMyTrip (`makemytrip.com`), UIDAI (`uidai.gov.in`), DigiLocker (`digilocker.gov.in`).

### Added — Non-Active Candidate Review Queue (`brand_candidates_review.json`)
- Queued `12` auxiliary/shortlink/regional domains (`t.me`, `discord.gg`, `s.team`, `aka.ms`, `airtel.com`, `vodafoneidea.com`, `netpnb.com`, `bobibanking.com`, `unionbankonline.co.in`, `irctctourism.com`, `visa.co.in`, `amazon.co.uk`) as `pending_review` (never active in official matcher).
- Queued `4` future candidate organisations (`stripe`, `zerodha`, `epfo`, `income_tax_india`) as `unverified`.
- Explicitly documented `8` rejected multi-tenant suffixes (`github.io`, `blogspot.com`, `web.app`, `firebaseapp.com`, `appspot.com`, `s3.amazonaws.com`, `cloudfront.net`, `azurewebsites.net`) routed out of the official brand registry and into `shared_hosting_providers.json`.

### Added — Shared-Hosting & Multi-Tenant Providers Registry (`shared_hosting_providers.json`)
- Added `20` verified multi-tenant hosting/cloud platforms with official documentation URLs, tenancy models, and strict separation from Block 2's ICANN-only PSL snapshot: GitHub Pages, GitLab Pages, Blogger, WordPress.com, Cloudflare Pages, Cloudflare Workers, Firebase Hosting, Google App Engine, Vercel, Netlify, Replit, Railway, Render, Heroku, AWS (S3 & Elastic Beanstalk), Amazon CloudFront, Azure App Service, Wix, Weebly, Shopify.

### Added — Offline Unicode 16.0.0 Security Datasets
- `uts39_confusables_16.0.0.txt` (SHA-256 `95bd0aad6dced5ebc63436f459c06ab21a8d107cd842fb57f5c3a1e91bca8611`) — Official Unicode Consortium UTS #39 confusables table matching Python `unicodedata` 16.0.0.
- `unicode_scripts_16.0.0.txt` (SHA-256 `9e88f0a677df47311106340be8ede2ecdacd9c1c931831218d2be6d5508e0039`) — Official Unicode Consortium UAX #24 Scripts table (version 16.0.0).
