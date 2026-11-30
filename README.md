# CyberShield AI (MERN + Python AI engine)

React + Tailwind + Recharts  ->  Express/Node  ->  MongoDB  ->  FastAPI Isolation Forest

## Chalane ke steps (3 terminal)
1. AI engine (Python 3.10+)
   cd ai-engine && pip install -r requirements.txt && python -m uvicorn main:app --port 8000
2. Backend (Node 18+)
   cd server && npm install && cp .env.example .env && npm start
   (MONGO_URI khali ho to memory use hoti hai. Atlas link daalo to MongoDB use hoga.)
3. Frontend (development)
   cd frontend-react && npm install && npm run dev      -> http://localhost:5173

## Production (ek hi server)
cd frontend-react && npm install && npm run build
cd ../server && npm start                               -> http://localhost:5000

## Login / Signup
Pehla signup admin banta hai. Uske baad server/.env mein ALLOW_SIGNUP=false kar do.
JWT_SECRET aur INGEST_KEY ko lambi random value se badlo (connectors INGEST_KEY use karte hain).

## Optional keys (server/.env)
MONGO_URI, ABUSEIPDB_KEY, N8N_WEBHOOK

## API
POST /api/events          event bhejo -> AI score -> save -> n8n alert
GET  /api/events          latest events
GET  /api/ips             IP summary
POST /api/ips/:ip/block   block/unblock
GET  /api/stats           severity counts
GET  /api/report/daily|weekly

## Deploy
Frontend: Vercel/Netlify | Server + AI engine: Render | DB: MongoDB Atlas
(Alag deploy karo to frontend ke vite.config.js proxy ki jagah API ka full URL use karo.)
