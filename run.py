import os
from app import create_app, db
from config import Config

app = create_app()

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    
    use_reloader = False  # Prevent duplicate Watchdog observers
    app.run(
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG,
        use_reloader=use_reloader,
    )
