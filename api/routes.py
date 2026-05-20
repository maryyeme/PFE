from flask import Blueprint, jsonify, request
from src.predictor import predict_ip

api = Blueprint("api", __name__)


@api.route("/", methods=["GET"])
def home():
    return jsonify({"message": "IP Risk Scoring API is running"})


@api.route("/predict", methods=["POST"])
def predict():
    try:
        data   = request.get_json()
        result = predict_ip(data)
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 400