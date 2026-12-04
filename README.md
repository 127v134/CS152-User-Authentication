# CS152-User-Authentication
**Secure Web App with User Authentication**

CS-152 (Programming Paradigms), San Jose State University

**Team:** Jonathan Tran and Aydan Kaneshiro

A Flask web application focused on secure user authentication and various web security practices.


## Security features:
| Feature | How it works |
|---|---|
| Password hashing | Werkzeug scrypt hashes with a per-user salt. Plaintext passwords are not stored |
|Role-based access control | ```role``` (```user```/ ```admin```) and a ```@role_required``` decorator. ```/admin``` is admin-only |
| Multi-factor authentication (TOTP) | Time-based one-time passwords with PyOTP, works with Google Authenticator, Microsoft Authenticator, and Authy |
| Encryption at rest | MFA secrets are encrypted with Fernet (```cryptography```) before they are saved to the database |
| CSRF protection | Flask-WTF ```CSRFProtect``` on every POST request, plus tokens in all forms |
| Session security | HttpOnly and SameSite cookies, secure cookies in production, 30 minute timeout, fresh session on login |
| Brute-force protection | Account locks for 15 minutes after 5 failed password or MFA attempts |
| Security headers | Flask-Talisman: Content Security Policy, X-Frame-Options, and more. HTTPS is forced in production |
| SQL injection | SQLAlchemy ORM with parameterized queries |
| Safe redirects | The ```?next=``` login redirect only accepts same-site paths |
| Secret handling | Keys and credentials live in a git-ignored ```.env``` file |

## Tech stack

Flask, PostgreSQL, Flask-SQLAlchemy / SQLAlchemy, Flask-Login, Flask-WTF/WTForms, Flask-Talisman, PyOTP, Werkzeug, cryptography, python-dotenv

## Setup (Windows, PowerShell)

Every user sets up their own virtual environment, ```.env``` file, and local database. None of these are shared through GitHub

1. Install prerequisites
- **Python 3.13 or newer** from python.org (tick "Add python.exe to PATH"). Check which version you're using ```python --version```
- **Gi**t from git-scm.com
- **PostgreSQL** from postgresql.org/download/windows. Keep default port ```5432``` and remember the ```postgres``` superuser password you set. Skip Stack Builder at the end of the installer.
- **An authenticator app** on your phone (Google Authenticator, Microsoft Authenticator, or Authy) to try the MFA feature

2. Clone the repo
```bash
git clone https://github.com/127v134/CS152-User-Authentication.git
cd CS152-User-Authentication
git checkout main
```
3. Create and activate the virtual environment
```bash
python -m venv venv
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
venv/Scripts/Activate.ps1
```

You should see (```venv```) at the start of your prompt. The ```venv/``` folder is in ```.gitignore``` and is never committed.

4. Install the packages
```bash
python -m pip install -r requirements.txt
```

Verify that the installations were successful:
```bash
python -c "import sys; print(sys.executable)"
python -c "import flask, flask_sqlalchemy, flask_login, flask_wtf, flask_talisman, pyotp, cryptography, dotenv, psycopg2; print('All imports OK')"
```

5. Create the database
Open pgAdmin 4, connect with your postgres password, select the postgres database, and open Tools > QueryTool. Run each statement separately:
```postgresql
CREATE USER appuser WITH PASSWORD '<password>';
CREATE DATABASE secureapp OWNER appuser;
```

You can always change the password using this command: ```ALTER USER appuser WITH PASSWORD '<new-password>'; ```

Confirm the login in SQL Shell (psql) with database ```sql secureapp``` and user ```sql appuser```. A ```sql secureapp=> ``` prompt confirms that it works correctly.

6. Create your ```.env``` file
In the project root (next to requirements.txt) create a file named ```.env``` :
```bash
APP_ENV=development
SECRET_KEY=<your-generated-secret-key>
FERNET_KEY=<your-fernet-key>
DATABASE_URL=postgresql+psycopg2://appuser:<your-password>@localhost:5432/secureapp
```

Generate your own ```SECRET_KEY```:
```python
python -c "import secrets; print(secrets.token_hex(32))"
```

Generate your own ```FERNET_KEY```:
```python
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```
Keep in mind that:
- App will not start without a ```SECRET_KEY ```, ```FERNET_KEY```, and ```DATABASE_URL``` (it will tell you what's missing)
- Back up your ```FERNET_KEY``` and never change it once someone has set up MFA. A different key makes the stored MFA secrets unreadable, so the users can no longer log in with a code
- URL must start with postgresql+psycopg2:// (SQLAlchemy will fail without +psycopg2)
- No quotes or spaces around ```=```
- Use letters and numbers only database password so you don't need URL encoding
- Do NOT commit ```.env``` and never paste it in a chat. It holds your database password and is already gitignored. Check with ```git status: .env``` should not be there.

7. Test the connection
```bash
python -c "import os; from dotenv import load_dotenv; from sqlalchemy import create_engine, text; load_dotenv(); print('SECRET_KEY loaded:', bool(os.environ.get('SECRET_KEY'))); print('DB result:', create_engine(os.environ['DATABASE_URL']).connect().execute(text('select 1')).scalar())"
```

Expected output:
```bash
SECRET_KEY loaded: True
DB result: 1
```

8. Run the tests
   
```python -m unittest discover -s tests -v```

9. Run the app

```python run.py```
Then open http://127.0.0.1:5000

## Using the app
| Page | URL | Visibility |
| --- | --- | --- |
| Home | ```/``` | Everyone |
| Register | ```/register``` | Anyone not logged in
| Log in | ```/login``` | Anyone not logged in
| User page | ```/user``` | Logged in users |
| Admin page | ```/admin``` | Admins only (403 error for everyone else or login page if logged out) |
| Set up MFA | ```/mfa/setup``` | Logged in users |
| MFA code check | ```/mfa/verify``` | Part of login after the password step |

## Turn on MFA
1. Log in and click **Set it up** on your user page
2. In your authenticator app, choose **Enter a setup key** (manual entry) and type the key shown on the page. Make sure you select the **time-based** option
3. Enter the 6-digit code from the app to confirm

After the setup, login now has two steps: the password, and the 6-digit code from the app. Codes generate every 30 seconds

## Make an admin

Newly registered accounts are always set to the user role. To promote a user to admin, run this in pgAdmin's Query Tool on the ```secureapp``` database:

```sql
UPDATE users SET role = 'admin' WHERE username = '<your-name>';
```

Log out and then log back in afterward to check

## Turn MFA off for a test account

Button doesn't exist yet, so run this in pgAdmin's Query Tool on ```secureapp```:

```sql
UPDATE users SET mfa_enabled = false, mfa_secret = NULL WHERE username = '<your-name>';
```

## Project Structure
```
CS152-User-Authentication/
├── app/
│   ├── static/css           # CSS and JS go here
│   ├── templates/           # HTML pages
│   ├── __init__.py          # app factory, extensions, security headers
│   ├── auth.py              # register, login, logout
│   ├── crypto.py            # Fernet encryption helpers
│   ├── decorators.py        # @role_required
│   ├── main.py              # home, user, and admin pages
│   ├── mfa.py               # MFA setup and code check
│   ├── models.py            # User model
│   └── utils.py             # safe-redirect check, shared login error message
├── tests/                   # unit tests
├──.env                      # your secrets (not committed)
├── .env.example             # variable names only, safe to commit
├── .gitignore
├── README.md
├── config.py                # loads .env, cookie and session settings
├── forms.py                 # WTForms form classes
├── requirements.txt
└── run.py                   # starts the app
```

## Known limitations
- Valid MFA code can be reused within 30 second window so it's vulnerable to a replay attack
- No recovery codes if a user loses their authenticator device
- No page for turning MFA off or changing their password
- Pages only have HTML and CSS
