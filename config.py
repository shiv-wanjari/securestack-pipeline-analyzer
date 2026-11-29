"""
INTENTIONALLY INSECURE CONFIG - FOR SECURITY TRAINING ONLY.

The values below are FAKE credentials. They follow the real formats
(AWS key, Stripe-style key, DB password) so that Gitleaks can detect
them and demonstrate the "secrets committed to repository" problem.
They do not work anywhere.
"""

DEBUG = True  # insecure: debug mode enabled

# Fake AWS credentials (pattern AKIA + 16 chars) -> Gitleaks rule: aws-access-token
AWS_ACCESS_KEY_ID = "AKIAZ7Q3XK2LMN4P8RTW"
AWS_SECRET_ACCESS_KEY = "q8Jd3kLm9PzX2vB7nR4tY6wE1uI0oP5aS3dF8gHj"

# Hard-coded database password -> generic secret
DATABASE_URL = "postgresql://admin:SuperSecret123!@prod-db.securestack.internal:5432/orders"

# Hard-coded JWT signing secret
JWT_SECRET = "my-very-secret-jwt-signing-key-do-not-share"
