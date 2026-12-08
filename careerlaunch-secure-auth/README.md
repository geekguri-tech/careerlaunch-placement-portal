# CareerLaunch — Student Career & Placement Portal (Secure Auth Edition)

A full-stack placement portal using HTML, CSS, vanilla JavaScript, Node.js, Express and SQLite.

## Included account types

### Student
- Register and sign in with a student account
- Edit profile details, skills, education and resume URL
- Browse jobs and internships
- Apply once per job
- Track application status

### Company / Recruiter
- Register and sign in with a company account
- Publish and delete company job posts
- View applicants for jobs owned by that company
- Change applicant status: Applied, In Review, Shortlisted, Rejected

## Requirements
- Node.js 18 or newer
- npm

## Run locally
1. Extract the ZIP and open the project folder in a terminal.
2. Install dependencies:
   ```bash
   npm install
   ```
3. Copy `.env.example` to `.env`.
4. Change `SESSION_SECRET` in `.env` to a long random secret.
5. Start the server:
   ```bash
   npm start
   ```
6. Open http://localhost:3000

The SQLite database and session database are created automatically. A few sample jobs are seeded on first run.

## Security included
- Passwords are hashed with bcrypt (12 rounds); plaintext passwords are never stored.
- Server-side sessions use HttpOnly, SameSite=Lax cookies.
- Session IDs are regenerated after registration and login.
- CSRF tokens are required for state-changing API requests.
- Helmet security headers are enabled.
- Login and registration endpoints are rate-limited.
- Role-based authorization is enforced by the server.
- Company job and applicant operations are restricted to records owned by that company.
- SQL queries are parameterized.

## Important production checklist
This is a learning/portfolio starter, not a security-audited production service. Before public deployment:
- Use HTTPS and set `NODE_ENV=production`.
- Set a strong private `SESSION_SECRET`; never commit `.env`.
- Configure trusted proxy settings for your hosting provider.
- Add email verification, password reset, account recovery and audit logging.
- Configure backups, database migrations, monitoring and stricter operational rate limits.
- Consider a managed database and a production-grade session store.
- Review privacy, retention and consent requirements for student applicant data.

## Notes
- This is a demo with real local database persistence. It does not send emails or upload resume files; students can save a resume URL.
- Companies only see applications submitted to jobs they own.
- Do not use real sensitive student information in a public demo.
