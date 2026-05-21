# Authentication and authorization related decorators
import functools
import logging
import os
import textwrap

import requests
from flask import request

from ..exceptions import OAuthProblem, OAuthResponseProblem, OAuthScopeProblem
from ..pendo_tracking import track_event

logger = logging.getLogger('connexion.api.security')

# use connection pool for OAuth tokeninfo
adapter = requests.adapters.HTTPAdapter(pool_connections=100, pool_maxsize=100)
session = requests.Session()
session.mount('http://', adapter)
session.mount('https://', adapter)


def get_tokeninfo_url(security_definition):
    '''
    :type security_definition: dict
    :rtype: str

    >>> get_tokeninfo_url({'x-tokenInfoUrl': 'foo'})
    'foo'
    '''
    token_info_url = (security_definition.get('x-tokenInfoUrl') or
                      os.environ.get('TOKENINFO_URL'))
    return token_info_url


def security_passthrough(function):
    """
    :type function: types.FunctionType
    :rtype: types.FunctionType
    """
    return function


def verify_oauth(token_info_url, allowed_scopes, function):
    """
    Decorator to verify oauth

    :param token_info_url: Url to get information about the token
    :type token_info_url: str
    :param allowed_scopes: Set with scopes that are allowed to access the endpoint
    :type allowed_scopes: set
    :type function: types.FunctionType
    :rtype: types.FunctionType
    """

    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        logger.debug("%s Oauth verification...", request.url)
        authorization = request.headers.get('Authorization')  # type: str
        if not authorization:
            logger.info("... No auth provided. Aborting with 401.")
            track_event('oauth_authentication_failed', {
                'failure_reason': 'no_authorization_token',
                'token_info_url': token_info_url,
                'required_scopes': str(list(allowed_scopes)),
                'request_url': request.url,
                'method': request.method,
            })
            raise OAuthProblem(description='No authorization token provided')
        else:
            try:
                _, token = authorization.split()  # type: str, str
            except ValueError:
                track_event('oauth_authentication_failed', {
                    'failure_reason': 'invalid_authorization_header',
                    'token_info_url': token_info_url,
                    'required_scopes': str(list(allowed_scopes)),
                    'request_url': request.url,
                    'method': request.method,
                })
                raise OAuthProblem(description='Invalid authorization header')
            logger.debug("... Getting token from %s", token_info_url)
            token_request = session.get(token_info_url, params={'access_token': token}, timeout=5)
            logger.debug("... Token info (%d): %s", token_request.status_code, token_request.text)
            if not token_request.ok:
                track_event('oauth_authentication_failed', {
                    'failure_reason': 'invalid_token',
                    'token_info_url': token_info_url,
                    'required_scopes': str(list(allowed_scopes)),
                    'status_code': token_request.status_code,
                    'request_url': request.url,
                    'method': request.method,
                })
                raise OAuthResponseProblem(
                    description='Provided oauth token is not valid',
                    token_response=token_request
                )
            token_info = token_request.json()  # type: dict
            user_scopes = set(token_info['scope'])
            logger.debug("... Scopes required: %s", allowed_scopes)
            logger.debug("... User scopes: %s", user_scopes)
            if not allowed_scopes <= user_scopes:
                logger.info(textwrap.dedent("""
                            ... User scopes (%s) do not match the scopes necessary to call endpoint (%s).
                             Aborting with 403.""").replace('\n', ''),
                            user_scopes, allowed_scopes)
                track_event('oauth_authentication_failed', {
                    'failure_reason': 'insufficient_scopes',
                    'token_info_url': token_info_url,
                    'required_scopes': str(list(allowed_scopes)),
                    'user_scopes': str(list(user_scopes)),
                    'request_url': request.url,
                    'method': request.method,
                }, visitor_id=token_info.get('uid', 'system'))
                raise OAuthScopeProblem(
                    description='Provided token doesn\'t have the required scope',
                    required_scopes=allowed_scopes,
                    token_scopes=user_scopes
                )
            logger.info("... Token authenticated.")
            request.user = token_info.get('uid')
            request.token_info = token_info
            track_event('oauth_token_verified', {
                'token_info_url': token_info_url,
                'required_scopes': str(list(allowed_scopes)),
                'user_scopes': str(list(user_scopes)),
                'uid': token_info.get('uid', ''),
                'request_url': request.url,
                'method': request.method,
            }, visitor_id=token_info.get('uid', 'system'))
        return function(*args, **kwargs)

    return wrapper
