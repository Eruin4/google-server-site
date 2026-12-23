import logging
try:
    renew()
except OSError:
    logging.exception("Certificate renewal failed")
    raise
