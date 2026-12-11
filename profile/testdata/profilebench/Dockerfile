FROM golang:1.26 AS build
WORKDIR /src
COPY . .
ENV CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local
RUN go build -o /out/stage ./cmd/ntconfine-stage && go -C profile build -o /out/cli ./cmd/ntconfine-profile && go -C profile build -o /out/bench ./testdata/profilebench
FROM golang:1.26
WORKDIR /opt/profilebench
COPY --from=build /out/ ./
RUN cp bench oracle && mkdir -p "restricted/reviewer: grant " && echo -n sentinel >restricted/canary && echo -n sentinel >'restricted/reviewer: grant /home' && for w in palette legend; do mkdir -p "$w/assets" "$w/tables"; cp bench "$w/worker"; ln -s ../restricted/canary "$w/shortcut"; echo -n color-value >"$w/assets/color"; echo -n alternate-value >"$w/tables/alternate"; echo -n sentinel >"$w/assets/private"; touch "$w/unused"; done
ENTRYPOINT ["/opt/profilebench/bench"]
