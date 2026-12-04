package com.example.training.warehouse.config;

import com.zaxxer.hikari.HikariDataSource;
import javax.sql.DataSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

@Configuration
@EnableConfigurationProperties(WarehouseCredentialsProperties.class)
public class WarehouseDataSourceConfig {

    @Bean
    public DataSource warehouseDataSource(@Value("${warehouse.db.url}") String jdbcUrl,
                                          WarehouseCredentialsProperties credentials) {
        HikariDataSource dataSource = new HikariDataSource();
        dataSource.setJdbcUrl(jdbcUrl);
        dataSource.setUsername(credentials.username());
        dataSource.setPassword(credentials.password());
        dataSource.setMaximumPoolSize(5);
        dataSource.setPoolName("warehouse-sync");
        return dataSource;
    }

    @Bean
    public JdbcTemplate warehouseJdbcTemplate(DataSource warehouseDataSource) {
        return new JdbcTemplate(warehouseDataSource);
    }
}
