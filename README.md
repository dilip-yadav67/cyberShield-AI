# CyberShield AI

Real-time security monitoring dashboard jo AI se suspicious events pakadta hai.

**Flow:** React Dashboard → Express/Node API → MongoDB → FastAPI AI Engine (Isolation Forest)

## Tech Stack

| Hissa | Technology |
|---|---|
| Frontend (`client/`) | React, Vite, Tailwind CSS, Recharts |
| Backend (`server/`) | Node.js 18+, Express, JWT auth |
| Database | MongoDB Atlas (optional, warna memory storage) |
| AI Engine (`ai-engine/`) | Python 3.10+, FastAPI, scikit-learn |

## Project Structure

```
cybershield-mern/
├── ai-engine/     # Python AI service (port 8000)
├── client/        # React frontend (port 5173 in dev)
└── server/        # Express API (port 5000)
```

## Local Setup

Teen alag terminal kholo.

### 1. AI Engine

```bash
cd ai-engine
pip install -r requirements.txt
python -m uvicorn main:app --port 8000
```

### 2. Backend

```bash
cd server
npm install
cp .env.example .env      # Windows PowerShell: copy .env.example .env
npm start
```

`MONGO_URI` khali chhodo to data memory mein rahega. MongoDB Atlas ka link daalo to database use hoga.

### 3. Frontend (development)

```bash
cd client
npm install
npm run dev
```

Browser mein kholo: http://localhost:5173

## Production (ek hi server)

```bash
cd client
npm install
npm run build

cd ../server
npm start
```

App chalega: http://localhost:5000

## Login / Signup

- Pehla signup apne aap **admin** ban jata hai.
- Admin banne ke baad `server/.env` mein `ALLOW_SIGNUP=false` kar do.
- `JWT_SECRET` aur `INGEST_KEY` ko lambi random value se badlo. Connectors `INGEST_KEY` use karte hain.

## Environment Variables (`server/.env`)

| Variable | Zaroori? | Kaam |
|---|---|---|
| `PORT` | Haan | Server port (default 5000) |
| `AI_URL` | Haan | AI engine ka URL (`http://localhost:8000`) |
| `JWT_SECRET` | Haan | Login token sign karne ke liye |
| `INGEST_KEY` | Haan | Connectors/agent ki authentication |
| `ALLOW_SIGNUP` | Haan | Admin banne ke baad `false` karo |
| `MONGO_URI` | Optional | MongoDB Atlas connection string |
| `ABUSEIPDB_KEY` | Optional | IP reputation check |
| `N8N_WEBHOOK` | Optional | High/Critical alert bhejne ke liye |

> Kabhi `.env` file GitHub par push mat karo.

## API Endpoints

| Method | Endpoint | Kaam |
|---|---|---|
| POST | `/api/events` | Event bhejo → AI score → save → n8n alert |
| GET | `/api/events` | Latest events |
| GET | `/api/ips` | IP summary |
| POST | `/api/ips/:ip/block` | IP block / unblock |
| GET | `/api/stats` | Severity counts |
| GET | `/api/report/daily` | Daily report |
| GET | `/api/report/weekly` | Weekly report |

## Deploy

| Hissa | Platform |
|---|---|
| Frontend | Vercel / Netlify |
| Server + AI Engine | Render |
| Database | MongoDB Atlas |

Frontend aur server alag deploy karo to `client/vite.config.js` ke proxy ki jagah API ka poora URL use karo.
