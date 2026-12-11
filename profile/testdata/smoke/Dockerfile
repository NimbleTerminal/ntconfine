FROM golang:1.26 AS build
WORKDIR /src
COPY . .
ENV CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local
RUN go build -o /out/stage ./cmd/ntconfine-stage && go -C profile build -o /out/profile-cli ./cmd/ntconfine-profile && go -C profile build -o /out/worker ./testdata/smoke
FROM golang:1.26
WORKDIR /opt/fixture
COPY --from=build /out/ ./
COPY profile/testdata/smoke/suite.json ./
COPY profile/testdata/smoke/profile.json ./proposal.json
COPY profile/testdata/smoke/run.sh ./
RUN cp worker oracle && cp worker child && mkdir -m 0700 closed && mkdir -p data private && echo fixture >data/input && echo disposable >private/canary && touch extra
CMD ["sh","run.sh"]
