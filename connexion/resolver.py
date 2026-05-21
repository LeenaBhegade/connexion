import logging
import re

import connexion.utils as utils
from connexion.exceptions import ResolverError
from connexion.pendo_tracking import track_event

logger = logging.getLogger('connexion.resolver')


class Resolution(object):
    def __init__(self, function, operation_id):
        """
        Represents the result of operation resolution

        :param function: The endpoint function
        :type function: types.FunctionType
        """
        self.function = function
        self.operation_id = operation_id


class Resolver(object):
    def __init__(self, function_resolver=utils.get_function_from_name):
        """
        Standard resolver

        :param function_resolver: Function that resolves functions using an operationId
        :type function_resolver: types.FunctionType
        """
        self.function_resolver = function_resolver

    def resolve(self, operation):
        """
        Default operation resolver

        :type operation: connexion.operation.Operation
        """
        operation_id = self.resolve_operation_id(operation)
        resolution = Resolution(self.resolve_function_from_operation_id(operation_id), operation_id)
        track_event('operation_resolved', {
            'operation_id': operation_id,
            'method': operation.method,
            'path': operation.path,
            'resolver_type': type(self).__name__,
            'has_x_router_controller': bool(operation.operation.get('x-swagger-router-controller')),
        })
        return resolution

    def resolve_operation_id(self, operation):
        """
        Default operationId resolver

        :type operation: connexion.operation.Operation
        """
        spec = operation.operation
        operation_id = spec.get('operationId')
        x_router_controller = spec.get('x-swagger-router-controller')
        if x_router_controller is None:
            return operation_id
        return '{}.{}'.format(x_router_controller, operation_id)

    def resolve_function_from_operation_id(self, operation_id):
        """
        Invokes the function_resolver

        :type operation_id: str
        """
        msg = 'Cannot resolve operationId "{}"!'.format(operation_id)
        try:
            return self.function_resolver(operation_id)
        except ImportError:
            import sys
            raise ResolverError(msg, sys.exc_info())
        except AttributeError:
            raise ResolverError(msg)


class RestyResolver(Resolver):
    """
    Resolves endpoint functions using REST semantics (unless overridden by specifying operationId)
    """

    def __init__(self, default_module_name, collection_endpoint_name='search'):
        """
        :param default_module_name: Default module name for operations
        :type default_module_name: str
        """
        Resolver.__init__(self)
        self.default_module_name = default_module_name
        self.collection_endpoint_name = collection_endpoint_name

    def resolve_operation_id(self, operation):
        """
        Resolves the operationId using REST semantics unless explicitly configured in the spec

        :type operation: connexion.operation.Operation
        """
        if operation.operation.get('operationId'):
            return Resolver.resolve_operation_id(self, operation)

        return self.resolve_operation_id_using_rest_semantics(operation)

    def resolve_operation_id_using_rest_semantics(self, operation):
        """
        Resolves the operationId using REST semantics

        :type operation: connexion.operation.Operation
        """
        path_match = re.search(
            '^/?(?P<resource_name>([\w\-](?<!/))*)(?P<trailing_slash>/*)(?P<extended_path>.*)$', operation.path
        )

        def get_controller_name():
            x_router_controller = operation.operation.get('x-swagger-router-controller')

            name = self.default_module_name
            resource_name = path_match.group('resource_name')

            if x_router_controller:
                name = x_router_controller

            elif resource_name:
                resource_controller_name = resource_name.replace('-', '_')
                name += '.' + resource_controller_name

            return name

        def get_function_name():
            method = operation.method

            is_collection_endpoint = \
                method.lower() == 'get' \
                and path_match.group('resource_name') \
                and not path_match.group('extended_path')

            return self.collection_endpoint_name if is_collection_endpoint else method.lower()

        controller_name = get_controller_name()
        function_name = get_function_name()
        resource_name = path_match.group('resource_name') if path_match else ''
        is_collection = (
            operation.method.lower() == 'get'
            and bool(path_match and path_match.group('resource_name'))
            and not bool(path_match and path_match.group('extended_path'))
        )
        track_event('rest_semantics_resolution_applied', {
            'method': operation.method,
            'path': operation.path,
            'resolved_controller_name': controller_name,
            'resolved_function_name': function_name,
            'resource_name': resource_name,
            'is_collection_endpoint': is_collection,
            'default_module_name': self.default_module_name,
        })
        return '{}.{}'.format(controller_name, function_name)
