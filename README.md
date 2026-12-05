# Auth Service (Spring Boot + MySQL + Spring Security + JWT cookie)

## Setup
1. Start MySQL (port 3306) and set username/password in `application.properties`.
2. Run `AuthServiceApplication` (Java 17+) or `mvn spring-boot:run`.
   Database `auth_db` and table `users` are created automatically.
3. Spring Security prints "Using generated security password" at startup - ignore it, it is not used.

## Endpoints
| Method | URL                       | Access    | Result                          |
|--------|---------------------------|-----------|---------------------------------|
| POST   | /api/auth/signup          | public    | 201, saves user                 |
| POST   | /api/auth/signin          | public    | 200, sets `jwt` HttpOnly cookie |
| POST   | /api/auth/logout          | public    | 200, clears cookie              |
| GET    | /api/user/me              | protected | 200 with valid cookie, else 401 |

Body for signup/signin: { "username": "ram", "password": "Ram@123" }

## Flow
signin -> JwtUtil creates token -> Set-Cookie: jwt=...
next request -> JwtAuthFilter (middleware) reads cookie -> validates -> SecurityConfig allows -> controller

## Notes
- Change `jwt.secret` before real use and keep it out of Git.
- `secure(false)` on the cookie is for http://localhost; use true with HTTPS.
- CSRF is disabled for easy Postman testing; enable it / keep SameSite for production.
