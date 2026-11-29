# NextID

Universal account service for NEXTDROIDER apps and websites.

## API
- `POST /api/register` — { username, password }
- `POST /api/login` — { username, password }
- `GET /api/me` — authenticated user (Bearer token)
- `POST /api/logout` — revoke current session
- `GET /api/health` — service/database health
- `/nextid.js` — browser SDK

## Browser SDK
```html
<script src="https://pcbrawlid.onrender.com/nextid.js"></script>
<script>
NextID.login("username", "password");
NextID.me();
NextID.logout();
</script>
```

SDK session tokens are kept in sessionStorage. API supports cross-origin requests with Authorization and Content-Type headers. Configure Render with DATABASE_URL.
