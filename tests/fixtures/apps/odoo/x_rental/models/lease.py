from odoo import api, fields, models
from odoo.exceptions import AccessError
from odoo.fields import Domain
from odoo.models import Query


class LeaseTerms(models.Model):
    _name = 'x_rental.lease.terms'
    _description = 'Lease terms'

    lease_id = fields.Many2one('x_rental.lease', required=True, ondelete='cascade')
    monthly_rent = fields.Float(groups='base.group_system')


class Lease(models.Model):
    _name = 'x_rental.lease'
    _description = 'Lease'

    name = fields.Char(required=True)
    tenant_id = fields.Many2one('res.users')
    current_terms_id = fields.Many2one('x_rental.lease.terms', bypass_search_access=True)

    @api.model_create_multi
    def create(self, vals_list):
        leases = super().create(vals_list)
        for lease in leases:
            lease.current_terms_id = self.env['x_rental.lease.terms'].sudo().create({'lease_id': lease.id})
        return leases

    @api.model
    def _search(self, domain, offset=0, limit=None, order=None, *, bypass_access=False, **kwargs):
        """Leases are private to the settings group: other users search them on their public fields only."""
        if self.browse().has_access('read') or bypass_access:
            return super()._search(domain, offset, limit, order, bypass_access=bypass_access, **kwargs)
        domain = Domain(domain)

        def adapt_condition(cond):
            if cond.field_expr != 'current_terms_id':
                return cond
            if cond.operator in ('any', 'not any'):
                raise AccessError(self.env._('You cannot search the terms of a lease.'))
            if cond.operator in ('any!', 'not any!'):
                if isinstance(cond.value, Query):
                    query = cond.value.subselect(cond.value.table.lease_id)
                else:
                    query = self.env['x_rental.lease.terms'].sudo()._search(Domain('id', 'any!', cond.value), active_test=False)  # sink: terms
                return Domain('id', cond.operator, query)
            return Domain('id', cond.operator, cond.value)
        domain = domain.map_conditions(adapt_condition)
        return super()._search(domain, offset, limit, order, bypass_access=True, **kwargs)
