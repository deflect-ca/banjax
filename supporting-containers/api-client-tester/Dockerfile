# Copyright (c) 2026, eQualit.ie inc.
# All rights reserved.
#
# This source code is licensed under the BSD-style license found in the
# LICENSE file in the root directory of this source tree.

FROM alpine:3.20

RUN apk add --no-cache bash curl jq

COPY api-client-test.sh /usr/local/bin/api-client-test.sh
RUN chmod +x /usr/local/bin/api-client-test.sh

ENV EDGE_URL=http://nginx \
    API_HOST=api-test.banjax \
    MIXED_HOST=api-mixed-test.banjax \
    OTHER_HOST=foo.test \
    MIN_REQUESTS_PER_MINUTE=30 \
    REQUEST_GAP_SECONDS=0.5

ENTRYPOINT ["/usr/local/bin/api-client-test.sh"]
