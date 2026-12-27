define(['uiElement'], function (Element) {
    'use strict';

    return Element.extend({
        defaults: {
            template: 'MSS_SecurityApiFirewall/history/summary',
            imports: {
                history: 'mss_api_firewall_history_listing.mss_api_firewall_history_listing_data_source:data'
            }
        },
        initObservable: function () {
            this._super().observe(['history']);
            return this;
        }
    });
});
