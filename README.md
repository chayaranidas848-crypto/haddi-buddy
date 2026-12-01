# Haddi Buddy — Advanced starter

A full-stack, responsive starter platform with:
- Home dashboard and bottom navigation
- Daily Updates, Education, Advice & Help, Marketplace, Future Ideas
- User registration and login (bcrypt password hashes)
- Server-side sessions stored in SQLite
- Shared Education access key, checked on the server
- Administrator role, content publishing/deletion, product creation
- Order-request recording (no payment processing)

## Requirements
- Node.js 20 or newer
- npm

## Setup
1. Extract this ZIP.
2. Open a terminal in the `haddi_buddy` folder.
3. Install dependencies:
   ```bash
   npm install
   ```
4. Copy `.env.example` to `.env`.
   - Windows PowerShell: `Copy-Item .env.example .env`
   - macOS/Linux: `cp .env.example .env`
5. Edit `.env`. Set a long random `SESSION_SECRET`, a strong admin password, admin email and your shared education key.
6. Start:
   ```bash
   npm start
   ```
7. Open http://localhost:3000

The first database startup creates the administrator account from `ADMIN_EMAIL` and `ADMIN_PASSWORD`. Keep `.env` private. The database is created in `data/haddi-buddy.sqlite`.

## First use
- Register a normal user from the Sign in button.
- Admin signs in using the credentials from `.env`.
- Admin can publish content from Daily Updates, Education, Advice & Help and Future Ideas.
- Admin can add products from Marketplace.
- Education: user must sign in and enter the shared key in `EDUCATION_SHARED_KEY`.
- Users can request products; these are saved as order requests. No money is collected.

## Important before public launch
This is a starter, not a finished commercial service. Before deployment:
- Use HTTPS and set `NODE_ENV=production`.
- Use a secure, private host and persistent disk for SQLite.
- Change all default credentials and secrets.
- Add rate limiting, CSRF protection, email verification, password reset and account recovery.
- Add admin audit logs, moderation/reporting and backups.
- Add a real payment provider only after business, tax, refund and security requirements are planned.
- Use a private file-storage service and authenticated download routes for paid/private PDFs. Do not place restricted files in `public/`.
- Review privacy policy, terms, content rights and applicable Indian laws.
- Set up a domain and test on mobile devices.

## Education key note
The shared key is stored in `.env` and validated on the server, not shipped to the browser. Once a user unlocks Education, that session remains unlocked until it expires or the user signs out. For stronger control, add re-verification or per-user permissions.

## Useful API routes
- `POST /api/register`, `POST /api/login`, `POST /api/logout`
- `GET /api/me`
- `POST /api/education/unlock`
- `GET /api/posts/:section`
- `POST /api/posts` (admin)
- `DELETE /api/posts/:id` (admin)
- `GET /api/products`, `POST /api/products` (admin)
- `POST /api/orders`, `GET /api/orders`
- `GET /api/admin/summary` (admin)
