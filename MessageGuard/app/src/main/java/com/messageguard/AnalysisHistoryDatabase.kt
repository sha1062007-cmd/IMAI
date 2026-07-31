package com.messageguard

import android.content.Context
import androidx.room.*
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(entities = [AnalysisResult::class], version = 6, exportSchema = false)
@TypeConverters(StringListConverter::class, VerdictConverter::class)
abstract class AnalysisHistoryDatabase : RoomDatabase() {
    abstract fun dao(): AnalysisHistoryDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // Initial migration step for database version 1 to 2
            }
        }

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE analysis_history ADD COLUMN messageSnippet TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE analysis_history ADD COLUMN reviewed INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE analysis_history ADD COLUMN userFeedback TEXT DEFAULT NULL")
                db.execSQL("ALTER TABLE analysis_history ADD COLUMN flaggedUrls TEXT NOT NULL DEFAULT ''")
            }
        }

        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE analysis_history ADD COLUMN explainabilityJson TEXT NOT NULL DEFAULT ''")
            }
        }

        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE analysis_history ADD COLUMN typosquatFlag INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE analysis_history ADD COLUMN senderReputationScore REAL NOT NULL DEFAULT 0.0")
            }
        }

        @Volatile private var INSTANCE: AnalysisHistoryDatabase? = null
        fun getInstance(context: Context): AnalysisHistoryDatabase =
            INSTANCE ?: synchronized(this) {
                Room.databaseBuilder(
                    context.applicationContext,
                    AnalysisHistoryDatabase::class.java,
                    "messageguard_db"
                )
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5, MIGRATION_5_6)
                .build().also { INSTANCE = it }
            }
    }
}
