FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY . .
RUN sh gradlew --no-daemon installDist

FROM eclipse-temurin:21-jre
WORKDIR /waf
COPY --from=build /src/build/install/waf-engine/lib/ lib/
COPY rules/ rules/
ENV WAF_BIND_ADDRESS=0.0.0.0
USER 10001
EXPOSE 5081
ENTRYPOINT ["java", "-cp", "lib/*", "waf.host.Host"]
