from odoo import fields, models


class ResUsers(models.Model):
    _inherit = 'res.users'

    x_lease_ids = fields.One2many('x_rental.lease', 'tenant_id', string='Leases')
