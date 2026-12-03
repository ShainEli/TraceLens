package io.tracelens.importer;

import java.sql.Connection;
import javax.sql.DataSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(name = "TL_PILOT_ENABLED", havingValue = "true")
class PilotSchema implements InitializingBean {
    private final DataSource dataSource;
    private final boolean governance;
    private final boolean exports;
    private final Mode analysis;
    private final CustomerMode customer;

    PilotSchema(DataSource dataSource) {
        this(dataSource, "off", "off", (Mode) null, null);
    }

    @Autowired
    PilotSchema(DataSource dataSource, @Value("${TL_GOVERNANCE:off}") String governance,
                @Value("${TL_EXPORTS:off}") String exports,
                ObjectProvider<Mode> analysis, ObjectProvider<CustomerMode> customer) {
        this(dataSource, governance, exports, analysis.getIfAvailable(), customer.getIfAvailable());
    }

    private PilotSchema(DataSource dataSource, String governance, String exports, Mode analysis,
                        CustomerMode customer) {
        this.dataSource = dataSource;
        this.governance = !"off".equals(governance);
        this.exports = !"off".equals(exports);
        this.analysis = analysis;
        this.customer = customer;
    }

    @Override
    public void afterPropertiesSet() throws Exception {
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try (var statement = connection.createStatement()) {
                statement.execute("SELECT pg_advisory_xact_lock(73291001)");
                LegacyNamingMigration.migratePostgres(connection);
                ScriptUtils.executeSqlScript(connection, new ClassPathResource("pilot-schema.sql"));
                if (governance) ScriptUtils.executeSqlScript(connection, new ClassPathResource("governance-schema.sql"));
                if (exports) ScriptUtils.executeSqlScript(connection, new ClassPathResource("exports-schema.sql"));
                if (analysis != null) {
                    ScriptUtils.executeSqlScript(connection, new ClassPathResource("analysis-model-schema.sql"));
                    for (String module : analysis.modules()) {
                        String schema = switch (module) {
                            case "linux" -> "linux-analysis-runs-schema.sql";
                            case "edr" -> "edr-analysis-runs-schema.sql";
                            case "middleware" -> "middleware-analysis-runs-schema.sql";
                            case "database" -> "database-analysis-runs-schema.sql";
                            default -> "windows-analysis-runs-schema.sql";
                        };
                        ScriptUtils.executeSqlScript(connection, new ClassPathResource(schema));
                    }
                    if (analysis.tiered()) {
                        ScriptUtils.executeSqlScript(connection, new ClassPathResource("tiered-analysis-schema.sql"));
                    }
                }
                if (customer != null) {
                    ScriptUtils.executeSqlScript(connection, new ClassPathResource("analysis-model-schema.sql"));
                    ScriptUtils.executeSqlScript(connection, new ClassPathResource("customer-analysis-schema.sql"));
                }
                if (analysis != null && analysis.unified()) {
                    ScriptUtils.executeSqlScript(connection, new ClassPathResource("settings-schema.sql"));
                }
                connection.commit();
            } catch (Exception error) {
                connection.rollback();
                throw error;
            }
        }
    }
}
