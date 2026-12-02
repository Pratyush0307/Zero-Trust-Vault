# Frontend & Dashboard Architecture

## 1. Visual Identity & Layout
- **Theme:** Dark Security SaaS UI (`#080D16` main background, `#0D1421` sidebar, `#111C2D` cards, `#16D9A6` primary accent, `#38BDF8` secondary accent) built on **Bootstrap 5.3.3** + custom `app/static/css/style.css`.
- **Reusable Partials (`app/templates/partials/`):** `_navbar.html`, `_sidebar.html`, `_flashes.html`, `_footer.html`.
- **Responsive Design:** Desktop persistent sidebar (`250px`), mobile collapsible navbar, responsive `.table-responsive` wrappers, `prefers-reduced-motion` support, and visible `:focus-visible` outlines.

## 2. Page-to-Route Mapping

| Page | Route | Auth / Role |
| :--- | :--- | :--- |
| Public Landing | `GET /` | Public |
| Register / Login | `GET/POST /register`, `GET/POST /login` | Public (rate-limited) |
| User Dashboard | `GET /dashboard` | `@login_required` |
| Profile & Security | `GET /profile` | `@login_required` |
| My Files (Search/Filter/Sort) | `GET /files` | `@login_required` |
| Upload Encrypted File | `GET/POST /files/upload` | `@login_required` |
| File Details / Download | `GET /files/<uuid>/details`, `/download` | `@login_required` + Zero-Trust PEP |
| Internal Sharing | `GET /sharing/my-shared-files`, `/sharing/files/<uuid>/permissions` | `@login_required` |
| External Sharing | `GET /external-sharing`, `/external-sharing/files/<uuid>/links` | `@login_required` |
| Public External Access | `GET /external-share/<token>`, `POST /verify-password`, `GET /download` | Public token + rate-limited |
| Admin Dashboard & Users/Files | `GET /admin/dashboard`, `/admin/users`, `POST /admin/users/<id>/status`, `GET /admin/files` | `@admin_required` |
| Admin Security Monitoring | `GET /admin/security*`, `POST /admin/security/audit-integrity/verify` | `@admin_required` |

## 3. Security & Privacy Guarantees
- All state-changing forms include `csrf_token`.
- Credentials, session IDs, and sharing tokens are never stored in browser `localStorage` or `sessionStorage`.
- Admin navigation is hidden from `USER` accounts and enforced server-side via `@admin_required` (`403` on unauthorized access).
- Administrators have metadata visibility on `/admin/files` without automatic plaintext download access.

## 4. Testing Instructions
```powershell
.\venv\Scripts\python.exe -m unittest tests.test_phase10_frontend -v
```
