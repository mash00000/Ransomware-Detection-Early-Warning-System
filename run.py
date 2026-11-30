import os
from app import create_app, db
from app.services.auth import ensure_local_credentials, ensure_helper_token, write_helper_config
from config import Config

app = create_app()

if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    backend_url = f"http://{Config.HOST}:{Config.PORT}"
    write_helper_config(app.instance_path, backend_url)

    print("\n" + "=" * 68)
    print("  RD-EWS — Ransomware Detection & Early Warning System (Module 3)")
    print(f"  Dashboard URL : {backend_url}")

    if Config.AUTH_ENABLED:
        username, _, first_run_pw = ensure_local_credentials(app.instance_path, Config.ADMIN_USERNAME)
        if first_run_pw:
            print("  Auth Mode     : Enabled (First-run credentials generated)")
            print(f"  Username      : {username}")
            print(f"  Password      : {first_run_pw}")
            print("  (Only salted hash is stored in instance/.auth_config.json)")
        else:
            print(f"  Auth Mode     : Enabled (username: {username}; set RD_ADMIN_PASSWORD or run scripts/reset_password.py)")
    else:
        print("  Auth Mode     : Disabled (RD_AUTH_ENABLED=false)")

    ensure_helper_token(app.instance_path)
    print("  Mac Helper    : open helpers/RDEWSHelper.app  (build with: cd helpers && ./build.sh)")
    print("=" * 68 + "\n")

    use_reloader = False  # Prevent duplicate Watchdog observers
    app.run(
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG,
        use_reloader=use_reloader,
    )
