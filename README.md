# Findr (Express + MongoDB)

## Run
1. Install Node.js (LTS) from nodejs.org.
2. In this folder: `npm install`
3. Copy `.env.example` to `.env` and fill in MONGODB_URI (Atlas connection string with your real password), JWT_SECRET (any long random text) and ADMIN_EMAILS.
4. `npm start`, then open http://localhost:3000

## Notes
- Admins: anyone whose email is in ADMIN_EMAILS. Register that email in the app first, then log in.
- Sign-up is limited to the endings in ALLOWED_DOMAINS (default @xu.edu.ph and @gmail.com). Admin emails are always allowed.
- Email verification is optional. Fill in the SMTP_* values in .env to turn it on.
- MongoDB collections (database "findr"): users, reports, claims, notifications. They are created automatically.
- Never share or commit .env. If Atlas says the connection is blocked, add your current IP under Network Access.
