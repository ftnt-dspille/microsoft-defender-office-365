from connectors.core.connector import Connector, ConnectorError, get_logger

from .operations import OPERATIONS, health_check

logger = get_logger('microsoft-defender-office-365-v2')


class MicrosoftDefenderOffice365(Connector):
    def execute(self, config, operation, params, **kwargs):
        action = OPERATIONS.get(operation)
        if action is None:
            raise ConnectorError('Unknown operation: {0}'.format(operation))
        logger.info('Executing action {0}'.format(operation))
        return action(config, params or {}, connector_info=kwargs.get('connector_info'))

    def check_health(self, config, **kwargs):
        return health_check(config, {}, connector_info=kwargs.get('connector_info'))
