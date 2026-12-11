FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /build

COPY pom.xml .
COPY src/main ./src/main
RUN --mount=type=cache,target=/root/.m2 mvn -B -ntp -Dmaven.test.skip=true package

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /build/target/*.jar /app/application.jar

# Docker Desktop routes this hostname to PostgreSQL and Ollama on the host.
ENV SPRING_DATASOURCE_URL=jdbc:postgresql://host.docker.internal:5432/security_agent \
    SPRING_JPA_HIBERNATE_DDLAUTO=update \
    SPRING_AI_OLLAMA_BASEURL=http://host.docker.internal:11434 \
    SPRING_AI_OLLAMA_CHAT_OPTIONS_MODEL=qwen3.5:4b \
    SPRING_AI_OLLAMA_CHAT_OPTIONS_TEMPERATURE=0.0

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/application.jar"]
