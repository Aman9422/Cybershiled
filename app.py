"""CyberShield × NexGuard — unified cybersecurity operations platform.

Entry point. All logic lives in the ``cybershield`` package:
  - services/  pure business logic (password, crypto, network, websec, audit)
  - routes/    Flask blueprints (identity, network, websec, audit)
"""

import os

from cybershield import create_app

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug, host="0.0.0.0", port=port)
