import os
from flask import Flask, jsonify, send_from_directory, render_template
from flask_cors import CORS
from config import Config
from database import init_db
from seed_data import seed_database

# Import blueprints
from routes.auth import auth_bp
from routes.employees import employees_bp
from routes.rbac import rbac_bp
from routes.risk import risk_bp
from routes.certifications import certifications_bp
from routes.compliance import compliance_bp
from routes.jml import jml_bp
from routes.requests import requests_bp
from routes.dashboard import dashboard_bp

def create_app():
    app = Flask(
        __name__,
        static_folder=os.path.join(os.path.dirname(__file__), "static"),
        template_folder=os.path.join(os.path.dirname(__file__), "templates")
    )
    app.config.from_object(Config)
    
    # Enable CORS for local React development
    CORS(app, resources={r"/api/*": {"origins": "*"}})
    
    # Register API Blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(employees_bp)
    app.register_blueprint(rbac_bp)
    app.register_blueprint(risk_bp)
    app.register_blueprint(certifications_bp)
    app.register_blueprint(compliance_bp)
    app.register_blueprint(jml_bp)
    app.register_blueprint(requests_bp)
    app.register_blueprint(dashboard_bp)
    
    @app.route("/api/health")
    def health():
        return jsonify({
            "status": "online",
            "platform": "SecureID - Intelligent Identity & Access Governance Platform",
            "version": "2.0.0",
            "database": Config.DB_TYPE
        })

    # Frontend Single-Page App delivery
    @app.route("/", defaults={"path": ""})
    @app.route("/<path:path>")
    def serve_frontend(path):
        static_file_path = os.path.join(app.static_folder, path)
        if path != "" and os.path.exists(static_file_path):
            return send_from_directory(app.static_folder, path)
        # Fallback to SPA index.html
        return send_from_directory(app.static_folder, "index.html")

    return app

if __name__ == "__main__":
    init_db()
    seed_database()
    app = create_app()
    port = int(os.environ.get("PORT", 5000))
    print(f"\n=======================================================")
    print(f" SecureID: Intelligent Identity Governance Platform")
    print(f" Ready at: http://127.0.0.1:{port}")
    print(f" Default Admin: admin@secureid.local / Admin@1234")
    print(f"=======================================================\n")
    app.run(host="127.0.0.1", port=port, debug=False)
