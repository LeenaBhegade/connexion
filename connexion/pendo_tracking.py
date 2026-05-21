import logging
import time

import requests

logger = logging.getLogger('connexion.pendo_tracking')

PENDO_TRACK_URL = 'https://data.pendo-dev.pendo-dev.com/data/track'
PENDO_INTEGRATION_KEY = '171f34bc-1d91-4034-859e-2076c57cfa30'

_session = requests.Session()


def track_event(event_name, properties=None, visitor_id='system', account_id='system'):
    """
    Send a track event to Pendo server-side API.

    :param event_name: Descriptive event name
    :param properties: Optional dict of event properties
    :param visitor_id: Unique user identifier
    :param account_id: Unique account identifier
    """
    try:
        payload = {
            'type': 'track',
            'event': event_name,
            'visitorId': visitor_id,
            'accountId': account_id,
            'timestamp': int(time.time() * 1000),
            'properties': properties or {},
        }
        _session.post(
            PENDO_TRACK_URL,
            json=payload,
            headers={
                'Content-Type': 'application/json',
                'x-pendo-integration-key': PENDO_INTEGRATION_KEY,
            },
            timeout=5,
        )
    except Exception:
        logger.debug('Failed to send Pendo track event: %s', event_name, exc_info=True)
