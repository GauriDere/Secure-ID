import os
import sys
from app import create_app
from database import init_db
from seed_data import seed_database

def main():
    print("===================================================================")
    print("  SecureID: Intelligent Identity & Access Governance Platform")
    print("  Enterprise SailPoint IGA / Linx Security Application")
    print("===================================================================")
    
    # Initialize DB & Seed Data
    init_db()
    seed_database()
    
    app = create_app()
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "127.0.0.1")
    
    print(f"\n[+] Platform Live at: http://{host}:{port}")
    print(f"[+] Default Admin Credentials:")
    print(f"    - Username / Email: admin@secureid.local (or admin)")
    print(f"    - Password:         Admin@1234")
    print(f"[+] Manager Credentials:   manager@secureid.local / Manager@1234")
    print(f"[+] Auditor Credentials:   auditor@secureid.local / Auditor@1234")
    print(f"[+] Spotlit High-Risk Case: EMP102 (Alex Rivera) - 75/100 High Risk")
    print(f"===================================================================\n")
    
    app.run(host=host, port=port, debug=False)

if __name__ == "__main__":
    main()
