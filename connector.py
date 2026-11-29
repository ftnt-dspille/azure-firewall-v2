""" Copyright start
  Copyright (C) 2008 - 2026 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

from pydantic import ValidationError

from connectors.core.connector import Connector, ConnectorError, get_logger

from .operations import check_health, operations
from .typed.models import OPERATION_MODELS

logger = get_logger('azure-firewall-v2')


class AzureFirewallV2(Connector):
    def execute(self, config, operation, params, **kwargs):
        if operation not in operations:
            raise ConnectorError('Unknown operation: {0}'.format(operation))
        input_model, output_model = OPERATION_MODELS[operation]
        try:
            checked = input_model.model_validate(params or {})
        except ValidationError as error:
            raise ConnectorError('Invalid input for {0}: {1}'.format(operation, _summary(error)))
        logger.info('Executing action %s', operation)
        result = operations[operation](config, checked.model_dump())
        try:
            return output_model.model_validate(result).model_dump(exclude_unset=True)
        except ValidationError as error:
            raise ConnectorError('Unexpected response for {0}: {1}'.format(operation, _summary(error)))

    def check_health(self, config):
        return check_health(config)


def _summary(error: ValidationError) -> str:
    first = error.errors()[0]
    where = '.'.join(str(part) for part in first.get('loc', ()))
    return '{0}: {1}'.format(where, first.get('msg', 'invalid'))
