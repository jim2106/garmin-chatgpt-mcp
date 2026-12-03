# API contract

The fixed outbound host is `https://personal.connectapi.garmin.com`.
Token exchange uses `POST /personalapitoken-service/personal-api/personal-api-key/token` with `Authorization: ApiKey ...`. Data requests use the returned bearer token. The Garmin key and token are never returned by MCP tools.

| Data | GET path | Parameters |
|---|---|---|
| Daily summary | `/usersummary-service/v2/dailysummaries` | `startDate`, `endDate` |
| Sleep | `/sleep-service/sleep/dailySleep` | `date` |
| Heart rate | `/wellness-service/wellness/dailyHeartRate` | `date` |
| HRV | `/hrv-service/hrv/{date}` | Path date |
| Stress | `/usersummary-service/stats/stress/daily/{start}/{end}` | Path dates |
| Body Battery | `/wellness-service/wellness/bodyBattery/reports/daily` | `startDate`, `endDate` |
| Activities | `/activitylist-service/activities/search/activities` | `start`, `limit`, optional paired `startDate`, `endDate` |

The MCP `health:read` scope belongs to this self-hosted inbound server; it is not a claim about Garmin's Personal API scopes. Each user's access must be verified using their own enabled key. No Business API OAuth flow or unofficial Garmin login is implemented. No China-region host switching is implemented.

Missing fields and nulls are preserved. No independent recovery-time endpoint is claimed. No arbitrary URL/HTTP tool, health mutation or background health cache is exposed.

Sources:

- [Garmin Personal API setup](https://developer.garmin.com/gc-developer-program/personal/personal-api/)
- [Garmin Personal API FAQ](https://developer.garmin.com/gc-developer-program/personal/personal-faq/)
- [Official endpoint documentation](https://developer.garmin.com/gc-developer-program/personal/swagger-docs/)
- [Official Python client reference](https://github.com/garmin/connect-personal-api-python)

This project implements its own MCP adapter and relies on the official endpoint contracts. Third-party packages retain their own licenses.
