import os

def charge(amount_cents: int) -> str:
    key = os.environ["STRIPE_SECRET_KEY"]  # read by NAME at runtime
    return f"charging {amount_cents} with key ending ...{key[-4:]}"
