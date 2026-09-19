from pyspark.sql import SparkSession
from pyspark.ml.feature import VectorAssembler, StringIndexer
from pyspark.ml.classification import RandomForestClassifier
from pyspark.ml.clustering import KMeans
from pyspark.ml.evaluation import MulticlassClassificationEvaluator, ClusteringEvaluator
from pyspark.sql.functions import col
import os

def run_spark_ml():
    spark = SparkSession.builder \
        .appName("THREVIA_SparkML") \
        .master("local[*]") \
        .getOrCreate()
        
    spark.sparkContext.setLogLevel("WARN")

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data_path = os.path.join(base_dir, "data", "processed", "aggregated_features.json")
    
    if not os.path.exists(data_path):
        print(f"Error: {data_path} not found.")
        return

    # Load data
    df = spark.read.json(data_path)
    
    # Feature Engineering
    feature_cols = [
        "total_bytes_sent", 
        "total_bytes_recv", 
        "total_duration", 
        "connection_count", 
        "avg_bytes_sent", 
        "avg_bytes_recv"
    ]
    
    # Drop rows with nulls in features
    df = df.na.drop(subset=feature_cols)

    assembler = VectorAssembler(inputCols=feature_cols, outputCol="features")
    feature_df = assembler.transform(df)

    # Prepare for classification
    # label is 'is_attacker' (0 or 1)
    ml_df = feature_df.select("src_ip", "features", col("is_attacker").alias("label"))
    
    # Split data
    train_data, test_data = ml_df.randomSplit([0.8, 0.2], seed=42)
    
    print("\n--- CLASSIFICATION (Random Forest) ---")
    rf = RandomForestClassifier(featuresCol="features", labelCol="label", numTrees=50)
    rf_model = rf.fit(train_data)
    
    predictions = rf_model.transform(test_data)
    
    evaluator_acc = MulticlassClassificationEvaluator(labelCol="label", predictionCol="prediction", metricName="accuracy")
    evaluator_f1 = MulticlassClassificationEvaluator(labelCol="label", predictionCol="prediction", metricName="f1")
    
    accuracy = evaluator_acc.evaluate(predictions)
    f1_score = evaluator_f1.evaluate(predictions)
    
    print(f"Accuracy = {accuracy:.4f}")
    print(f"F1 Score = {f1_score:.4f}")
    
    # Save Model (optional, we can just print metrics for this demo)
    # rf_model.write().overwrite().save(os.path.join(base_dir, "data", "processed", "rf_model"))

    print("\n--- CLUSTERING (K-Means for Anomalies) ---")
    # Using K-Means to find unusual clusters (K=4)
    kmeans = KMeans(featuresCol="features", k=4, seed=42)
    kmeans_model = kmeans.fit(ml_df)
    
    cluster_predictions = kmeans_model.transform(ml_df)
    
    evaluator_cluster = ClusteringEvaluator(featuresCol="features", predictionCol="prediction")
    silhouette = evaluator_cluster.evaluate(cluster_predictions)
    
    print(f"Silhouette with squared euclidean distance = {silhouette:.4f}")
    
    # kmeans_model.write().overwrite().save(os.path.join(base_dir, "data", "processed", "kmeans_model"))

    spark.stop()

if __name__ == "__main__":
    # execute from within batch dir or set path appropriately
    # The paths are relative to the script's execution directory, assuming it's run from `batch/`
    run_spark_ml()
