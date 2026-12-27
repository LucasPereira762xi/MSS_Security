define(['uiElement'], function (Element) {
    'use strict';

    return Element.extend({
        defaults: {
            template: 'MSS_SecurityApiFirewall/metrics/summary',
            imports: {
                metrics: 'mss_api_firewall_metrics_listing.mss_api_firewall_metrics_listing_data_source:data'
            }
        },
        initObservable: function () {
            this._super().observe(['metrics']);
            return this;
        }
    });
});
